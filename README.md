# EDR — Cross-Platform Security Event Pipeline

A from-scratch **Endpoint Detection & Response (EDR)** prototype built as a university
software-engineering project (Softwareentwicklungsprojekt, THWS). It collects security
telemetry from **Windows and Linux** endpoints, ships it to a central server, validates it,
and runs it through a pipeline of **MITRE ATT&CK–oriented detectors** that raise alerts —
with a live, game-style dashboard to watch it happen.

> **In one sentence:** agents collect endpoint telemetry → a FastAPI server validates it →
> a factory of ~20 detectors flags malicious activity → alerts surface in a live dashboard,
> and we can prove detection works three different ways.

---

## Table of contents
- [What it is](#what-it-is)
- [Architecture](#architecture)
- [Features](#features)
- [Tech stack](#tech-stack)
- [Repository structure](#repository-structure)
- [How it works (the pipeline)](#how-it-works-the-pipeline)
- [Detection rules](#detection-rules)
- [How we test detection](#how-we-test-detection)
- [Getting started](#getting-started)
- [Project status (planned vs. delivered)](#project-status-planned-vs-delivered)
- [Known limitations](#known-limitations)
- [Team](#team)

---

## What it is

An EDR watches endpoints, detects malicious behaviour, and raises alerts. Ours is built
**from scratch** — our own backend, our own detection rules — and is **cross-platform**:

- **Windows** endpoints are monitored via **Sysmon** (System Monitor).
- **Linux** endpoints are monitored via **auditd** (the Linux audit daemon).

Both push their logs to one central **FastAPI** server, which validates every event with
**Pydantic** and runs it through a modular detection pipeline. Any hit becomes an alert,
visible in a C&C dashboard and a live "bubble arena" visualization.

The whole thing runs on a small **Proxmox** cluster: a Windows backend server, three
Windows client VMs, a Linux client VM, and an Ansible control node.

---

## Architecture

```
   ENDPOINTS (collect their own telemetry)          SERVER (FastAPI, central)
  ────────────────────────────────────────         ──────────────────────────────
   Windows:  Sysmon → agent/client.py ─┐
             (win32evtlog, push)        │  HTTP POST (JSON, batched every 1s)
                                        ├──►  /api/ingest/json/{client_id}
   Linux:    auditd → linux/            │            │
             auditd_client.py ─────────┘            ▼
                                            Pydantic validation  (schemas/)
                                                     │  (bad data → HTTP 422)
                                                     ▼
                                            Detection pipeline  (services/pipeline_service.py)
                                              for each event → for each detector → analyze()
                                                     │
                                            hit → AlertStore.save() → alerts.json
                                                     │
                                            GET /api/alerts  ◄── dashboard + bubble arena
```

**Data flows one direction:** endpoints *push* logs; the server *detects*. The server never
sends logs back to clients.

---

## Features

- **Cross-platform collection** — Windows (Sysmon) and Linux (auditd) agents.
- **Push-based Windows collection** — subscribes to the event log (`EvtSubscribe`), so events
  arrive the instant they happen (no polling), buffered thread-safely.
- **Strict validation** — Pydantic schemas with a discriminated union over `event_type`, and
  29 typed Sysmon event models. Invalid data is rejected with HTTP 422 instead of crashing.
- **Modular detection engine** — a **Factory/Strategy** pattern: each detector self-registers
  with a decorator, so adding a rule is one class, no central list to edit.
- **~20 MITRE ATT&CK detectors** across command-and-control, execution, defense evasion,
  persistence, and credential access — for both Windows and Linux.
- **Three ways to test detection** — real WinRM attacks, poisoned-log injection, and
  standalone simulation scripts.
- **Live visualizations** — a C&C dashboard and a game-style "bubble arena" that shows
  attacks flying at machines and being caught in real time.
- **Fleet automation** — Ansible playbooks + a WinRM "chaos engine" to deploy and attack the
  fleet.

---

## Tech stack

| Area | Tools |
|---|---|
| Backend / API | **FastAPI**, **Uvicorn** (ASGI server) |
| Validation | **Pydantic** (typed schemas, discriminated unions) |
| Windows telemetry | **Sysmon**, `pywin32` (`win32evtlog`) |
| Linux telemetry | **auditd** |
| Transport | HTTP + JSON (`requests`) |
| Remote attacks | **pywinrm** (WinRM) |
| Alert popup (demo) | **PySide6** (Qt) |
| Infrastructure | **Proxmox** (VMs), **Ansible** (deployment) |
| Language | **Python 3.10** |

---

## Repository structure

```
src/
├── agent/                     # Windows endpoint agent
│   ├── client.py              #   main loop: collect → log locally → POST
│   ├── eventscanner.py        #   Sysmon subscription + XML parsing + buffer
│   ├── logger.py              #   durable local copy (JSONL)
│   └── sensor.py              #   mock telemetry generator (local testing)
└── backend/app/               # FastAPI backend
    ├── main.py                #   app entry point (Uvicorn)
    ├── api/                   #   HTTP routes
    │   ├── router.py          #     aggregates all routers under /api
    │   ├── ingest.py          #     POST /api/ingest/json/{client_id}
    │   ├── alerts.py          #     GET  /api/alerts
    │   ├── clients.py         #     client registry + stats
    │   ├── dashboard.py       #     C&C dashboard + WinRM "chaos" attacks
    │   └── arena.py           #     bubble-arena visualization + log injection
    ├── core/dependencies.py   #   dependency-injection singletons
    ├── schemas/               #   Pydantic models
    │   ├── logs.py            #     PolymorphicLogEvent (network / sysmon / auditd)
    │   └── sysmon_events.py   #     29 typed Sysmon event schemas
    ├── services/              #   business logic
    │   ├── ingestion_service.py
    │   ├── pipeline_service.py#     the detection pipeline (double loop)
    │   ├── client_service.py
    │   ├── alert_store.py     #     alerts.json persistence
    │   ├── attack_log.py      #     launched-attack log + technique map
    │   └── poison_logs.py     #     crafted events for injection testing
    └── detection/             #   the detection engine
        ├── base.py            #     BaseDetector (ABC) + helpers
        ├── factory.py         #     DetectorFactory (auto-registry)
        ├── notifications.py   #     PySide6 alert popup
        └── rules/             #     the detectors, grouped by tactic
            ├── command_and_control.py
            ├── execution.py
            ├── defense_evasion.py
            ├── persistence.py
            ├── memory.py
            ├── custom.py
            └── linux_auditd.py
linux/                         # Linux endpoint agent
├── auditd_output.py           #   auditd reader + parser
└── auditd_client.py           #   Linux transport loop
viruses/                       # attack-simulation scripts (one per technique)
├── run_all.py                 #   run every simulation in sequence
└── inject_logs.py             #   standalone poisoned-log injector
install/                       # Windows Sysmon install (run the .bat as admin)
├── install_sysmon.bat         #   installs Sysmon with our config
├── sysmon64.exe               #   bundled Sysmon binary
└── sysmon_config.xml          #   which events Sysmon logs
ansible_scripts/               # fleet deployment/automation playbooks
requirements.txt
```

---

## How it works (the pipeline)

1. **Collect** — the agent subscribes to Sysmon (Windows) or tails the audit log (Linux),
   normalises each event into a uniform dict, and buffers it in a thread-safe list.
2. **Ship** — once per second the agent writes a local copy and POSTs the batch as JSON to
   `/api/ingest/json/{client_id}`.
3. **Validate** — FastAPI parses the body against Pydantic schemas. `event_type` selects
   network/sysmon/auditd; for Sysmon, `event_id` selects one of 29 typed models. Anything
   that doesn't fit is rejected with **HTTP 422**.
4. **Detect** — the pipeline shows every event to every detector:
   `for each event → for each detector → detector.analyze(event)`. Each detector is a small
   class that **gates** (is this my kind of event?), **extracts** the fields it cares about,
   and **matches** using a set, a regex, or a bitmask.
5. **Alert** — a hit is written to `alerts.json` with a timestamp, severity, MITRE technique,
   and message, and surfaced at `GET /api/alerts`.

The glue tying it together is a detector's **`name`** string: it is set on the detector,
copied into each alert, mapped from each attack script, and matched by the dashboard.

---

## Detection rules

Detectors live in `src/backend/app/detection/rules/`. Each maps to a MITRE ATT&CK technique.

| Detector | Technique | OS | Fires on |
|---|---|---|---|
| C2 Port Detector | T1071 | Win | Connection to a known C2 port (4444, 1337, …) |
| Protocol Mismatch | T1571 | Win | Internal→external traffic on a non-web port |
| Suspicious DNS Query | T1071.004 | Win | DGA-like / dynamic-DNS / `.onion` domains |
| Suspicious Parent-Child | T1204.002 | Win | Office/browser spawning a shell |
| LOLBIN Abuse | T1218 | Win | `certutil -urlcache`, `mshta http`, … |
| Suspicious Command-Line | T1059.001 | Win | Encoded/download-cradle PowerShell |
| Obfuscated Command-Line | T1027 | Win | Caret/backtick/base64 obfuscation |
| Suspicious Execution Path | T1036.005 | Win | Exe run from Temp/AppData/Public |
| System Process Spoof | T1036.005 | Win | System name run outside System32 |
| Registry Persistence | T1547.001 | Win | Writes to Run / Winlogon keys |
| Suspicious File Write | T1105 | Win | Exe written to a startup/driver dir |
| Remote Thread Injection | T1055.003 | Win | CreateRemoteThread into a sensitive process |
| LSASS Access / Credential Dump | T1003.001 | Win | Opening `lsass.exe` with read/dump access |
| AV / Defender Tampering | T1562.001 | Win | `Set-MpPreference … Disable…` |
| Firewall Tampering | T1562.004 | Win | `netsh … firewall off` |
| Linux Reverse Shell | T1059.004 | Linux | `nc`/`ncat`/`socat`, or `/dev/tcp/` |
| Linux Credential Access | T1003.008 | Linux | Access to `/etc/shadow` |
| Linux Persistence | T1053.003 | Linux | `crontab` / cron / systemd / `.bashrc` |
| Linux Tool Transfer | T1105 | Linux | `wget` / `curl` execution |
| Linux Suspicious Execution | T1059.004 | Linux | Binary run from `/tmp`, `/dev/shm` |

Severity (`critical` / `high` / `medium` / `low`) is declared on each detector class.

---

## How we test detection

We can trigger attacks — and prove the detectors fire — in three ways:

1. **Real attacks (WinRM)** — the server logs into a Windows client over WinRM and runs the
   attack *there*; that client's own Sysmon reports it back through the normal pipeline.
   (Windows only — WinRM can't reach Linux.)
2. **Poisoned-log injection** — the server crafts the exact log a compromised machine *would*
   have sent and feeds it to the ingest endpoint. It runs the **real** detectors, needs no
   WinRM or agents, and is how we test Linux. See `viruses/inject_logs.py` and
   `POST /api/arena/inject`.
3. **Simulation scripts** — `viruses/*.py`, one per technique, that perform the real action
   on a test box so Sysmon records it. Run all of them with `python viruses/run_all.py`.

The **bubble arena** (`/api/arena/live`) visualizes this: launch an attack and watch it fly
at the target machine and get caught, with the alert counter ticking up live. A pure-demo
mode (`/api/arena/sim`) needs no infrastructure at all.

---

## Getting started

### Requirements
- Python 3.10, `pip install -r requirements.txt`
- **Windows endpoints:** install Sysmon by running **`install/install_sysmon.bat` as Administrator**
  (it applies the bundled `sysmon64.exe` with our `sysmon_config.xml`).
- **Linux endpoints:** install and enable auditd:
  ```bash
  sudo apt install auditd          # Debian/Ubuntu (or: sudo dnf install audit)
  sudo systemctl enable --now auditd
  ```

### 1. Run the backend (on the server)
```bash
cd src/backend/app
python main.py            # serves on http://0.0.0.0:8000
```

### 2. Run the Windows agent (on each Windows client)
**First install Sysmon (one-time):** right-click **`install/install_sysmon.bat` → Run as
administrator** (it installs `sysmon64.exe` with our `sysmon_config.xml`). Then start the agent:
```bash
cd src/agent
python client.py         # streams Sysmon events to the backend
```
> The backend IP is set in `client.py` (`backend_url`).

### 3. Run the Linux agent (on the Linux client)
**First install and enable auditd (one-time):**
```bash
sudo apt install auditd && sudo systemctl enable --now auditd
```
Then run the agent as root **from the repo root**:
```bash
sudo .venv/bin/python -m linux.auditd_client
```

### 4. See it working
- **Bubble arena (live):** `http://<server>:8000/api/arena/live`
- **Bubble arena (demo, no infra):** `http://<server>:8000/api/arena/sim`
- **C&C dashboard:** `http://<server>:8000/api/dashboard/`
- **Raw alerts:** `http://<server>:8000/api/alerts`

### 5. Fire test attacks
```bash
# Poisoned-log injection from anywhere that can reach the backend:
python viruses/inject_logs.py <server-ip>

# Or run the real simulation scripts on a monitored Windows box:
python viruses/run_all.py <server-ip>
```

---

## Project status (planned vs. delivered)

We deliberately **narrowed scope** over three sprints (per our Sprint documentation) from an
ambitious modular anomaly-detection platform down to a **solid, working detection pipeline**.

**Delivered:** cross-platform collection (Windows + Linux), Pydantic validation, a modular
factory of ~20 ATT&CK detectors, Proxmox multi-VM setup, telemetry simulators, and live
dashboards.

**Consciously left out / not finished:**
- An **ML/statistical anomaly-detection model** (the original Sprint-1 goal — replaced by
  rule-based signature detection).
- A full **automated test suite** (API, integration, and error-case tests).
- Collection from **all Windows log sources** (only Sysmon is active; other channels are
  scaffolded but commented out).
- **Configurable server addresses** (IPs and `client_id` are currently hard-coded).
- **Scalability** for many clients / high log volume (no message queue; JSON-file storage).
- **Response / remediation** actions — this is a *detection* system, not yet a responding one.

---

## Known limitations

- **No authentication or TLS** — transport is plain HTTP. Prototype only.
- **No send retry / acknowledgement** — a failed POST loses events from the backend (the
  local JSONL copy survives). No delivery guarantee.
- **Hard-coded identity** — every agent reports as `client_01`; alerts trace by IP, not host.
- **auditd parser gaps** — some fields (e.g. exact file paths) are dropped before reaching the
  server; Linux detectors key off the executable path, which is reliable.
- **Log-deletion blind spot** — wiper/ransomware can delete logs before they're collected.

---

## Team

Built for the **Softwareentwicklungsprojekt** at **THWS** (Technische Hochschule
Würzburg-Schweinfurt), Sommersemester 2026.

- Mahmut Ekrem Acar
- Dominik Rode
- Arthur Schellhase-Weißenseel
- Yiğit Savasir
- *(+ team members — please confirm the full roster/spelling before submitting)*

Repository: <https://git.fiw.fhws.de/k60644/swprojekt>

> Educational / academic project. Not hardened for production use.
