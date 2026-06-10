"""
EDR Command & Control Dashboard

New routes (all under /api/dashboard/):
  GET  /              -> embedded HTML dashboard
  POST /git-sync      -> git pull on the server
  POST /deploy        -> run Ansible fleet deployment
  POST /chaos         -> launch N random attack simulations
  GET  /task/{id}     -> poll background task status
  GET  /attacks       -> list attack log entries
  POST /attacks/clear -> clear attack log
"""
import configparser
import os
import random
import subprocess
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from typing import List

from fastapi import APIRouter
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from services.attack_log import attack_log, VIRUS_MAP

router = APIRouter(prefix="/dashboard", tags=["dashboard"])

# ---------------------------------------------------------------------------
# Server-side config — override with environment variables as needed
# ---------------------------------------------------------------------------
# Repo root: auto-detected from this file's location (works on Windows & Linux)
_HERE = os.path.dirname(os.path.abspath(__file__))
REPO_PATH    = os.environ.get("EDR_REPO_PATH",
                               os.path.normpath(os.path.join(_HERE, "..", "..", "..", "..")))
INVENTORY    = os.environ.get("EDR_INVENTORY", "/root/edr-automation/inventory.ini")

# WinRM credentials for direct Windows client connections (chaos engine)
WINRM_USER   = os.environ.get("EDR_WINRM_USER", "Administrator")
WINRM_PASS   = os.environ.get("EDR_WINRM_PASS", "user")
WINRM_PORT   = int(os.environ.get("EDR_WINRM_PORT", "5985"))
BACKEND_IP   = os.environ.get("EDR_BACKEND_IP", "192.168.100.53")

# Ansible config (only used for Deploy Fleet, not chaos)
DEPLOY_PLAYBOOK = os.environ.get("EDR_DEPLOY_PLAYBOOK", "/root/edr-automation/deploy_agent.yml")

# ---------------------------------------------------------------------------
# Inline PowerShell commands per virus script (no Ansible dependency)
# ---------------------------------------------------------------------------
def _chaos_ps(virus_script: str) -> str:
    """Return the PowerShell command that simulates the given virus script."""
    cmds = {
        "c2_beacon.py": (
            f"try {{ $c = New-Object Net.Sockets.TcpClient; "
            f"$c.Connect('{BACKEND_IP}', 4444); $c.Close() }} catch {{}}"
        ),
        "encoded_powershell.py": (
            "$b = [Convert]::ToBase64String("
            "[Text.Encoding]::Unicode.GetBytes(\"Write-Output 'EDR_CHAOS_T1059'\")); "
            "powershell.exe -NonInteractive -NoProfile -EncodedCommand $b"
        ),
        "registry_persistence.py": (
            'reg add "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" '
            '/v EDRChaosTest /t REG_SZ /d "calc.exe" /f; '
            "Start-Sleep -Seconds 3; "
            'reg delete "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" '
            "/v EDRChaosTest /f"
        ),
        "lolbin_certutil.py": (
            '$a = New-ScheduledTaskAction -Execute "certutil.exe" '
            f'-Argument "-urlcache -split -f http://{BACKEND_IP}:8000/api/clients '
            'C:\\Windows\\Temp\\chaos_probe.txt"; '
            "$t = New-ScheduledTaskTrigger -Once -At (Get-Date).AddSeconds(2); "
            'Register-ScheduledTask -TaskName "EDRChaos_certutil" -Action $a -Trigger $t -Force | Out-Null; '
            'Start-ScheduledTask "EDRChaos_certutil"; Start-Sleep 6; '
            'Unregister-ScheduledTask "EDRChaos_certutil" -Confirm:$false -EA SilentlyContinue; '
            'if (Test-Path "C:\\Windows\\Temp\\chaos_probe.txt") '
            '{ Remove-Item "C:\\Windows\\Temp\\chaos_probe.txt" -Force }'
        ),
        "defender_disable.py": (
            "Set-MpPreference -DisableRealtimeMonitoring 1; "
            "Start-Sleep -Seconds 3; "
            "Set-MpPreference -DisableRealtimeMonitoring 0"
        ),
        "obfuscated_cmd.py": (
            "Start-Process powershell "
            "-ArgumentList '-NonInteractive','-NoProfile','-Command',"
            "'G`e`t`-`P`r`o`c`e`s`s | Select-Object -First 1 | Out-Null' "
            "-Wait -NoNewWindow"
        ),
        "lsass_access.py": (
            "$p = (Get-Process lsass -EA SilentlyContinue).Id; "
            "if ($p) { Add-Type -TypeDefinition ("
            "'using System; using System.Runtime.InteropServices; "
            "public class CK { "
            "[DllImport(\"kernel32.dll\")] public static extern IntPtr OpenProcess(uint a, bool b, int p); "
            "[DllImport(\"kernel32.dll\")] public static extern bool CloseHandle(IntPtr h); }'"
            "); $h = [CK]::OpenProcess(0x0410, $false, $p); "
            "if ($h -ne [IntPtr]::Zero) { [CK]::CloseHandle($h) | Out-Null } }"
        ),
    }
    return cmds.get(virus_script, "Write-Output 'EDR_CHAOS_NOOP'")

# ---------------------------------------------------------------------------
# In-memory task store — tracks background job status
# ---------------------------------------------------------------------------
_tasks: dict = {}
_lock = threading.Lock()


def _new_task() -> str:
    tid = str(uuid.uuid4())[:8]
    with _lock:
        _tasks[tid] = {"status": "running", "output": "", "progress": 0, "total": 1}
    return tid


def _update_task(tid: str, **kwargs) -> None:
    with _lock:
        if tid in _tasks:
            _tasks[tid].update(kwargs)


# ---------------------------------------------------------------------------
# Inventory parser — reads [windows_clients] or [windows] group
# ---------------------------------------------------------------------------
def _get_windows_clients() -> List[str]:
    cfg = configparser.ConfigParser(allow_no_value=True)
    try:
        cfg.read(INVENTORY)
    except Exception:
        pass
    for section in ("windows_clients", "windows"):
        if section in cfg:
            clients = [k.strip() for k in cfg[section] if k.strip()]
            if clients:
                return clients
    return ["192.168.100.156", "192.168.100.161", "192.168.100.165"]


# ---------------------------------------------------------------------------
# Background task implementations
# ---------------------------------------------------------------------------
def _bg_git_sync(tid: str) -> None:
    try:
        # Use shell=True on Windows so git is found via PATH even without full path
        r = subprocess.run(
            "git pull origin main",
            cwd=REPO_PATH, capture_output=True, text=True, timeout=60, shell=True,
        )
        _update_task(tid,
                     status="done" if r.returncode == 0 else "error",
                     output=(r.stdout + r.stderr).strip())
    except Exception as exc:
        _update_task(tid, status="error", output=str(exc))


def _bg_deploy(tid: str) -> None:
    try:
        r = subprocess.run(
            ["ansible-playbook", DEPLOY_PLAYBOOK, "-i", INVENTORY],
            capture_output=True, text=True, timeout=600,
        )
        _update_task(tid,
                     status="done" if r.returncode == 0 else "error",
                     output=(r.stdout + r.stderr)[-3000:])
    except Exception as exc:
        _update_task(tid, status="error", output=str(exc))


def _bg_chaos(tid: str, plan: list) -> None:
    total = len(plan)
    _update_task(tid, total=total, progress=0)
    errors: list = []

    def _run_one(attack: dict) -> None:
        target = attack["target_ip"]
        script = attack["virus_script"]
        try:
            import winrm  # pip install pywinrm
            session = winrm.Session(
                target=f"http://{target}:{WINRM_PORT}/wsman",
                auth=(WINRM_USER, WINRM_PASS),
                transport="ntlm",
                read_timeout_sec=60,
                operation_timeout_sec=50,
            )
            ps_cmd = _chaos_ps(script)
            result = session.run_ps(ps_cmd)
            if result.status_code != 0:
                errors.append(f"{target}/{script}: ps exit {result.status_code} — {result.std_err[:200]}")
        except ImportError:
            errors.append("pywinrm not installed in this Python env — run: pip install pywinrm")
        except Exception as exc:
            errors.append(f"{target}/{script}: {type(exc).__name__}: {exc}")
        finally:
            with _lock:
                if tid in _tasks:
                    _tasks[tid]["progress"] = _tasks[tid].get("progress", 0) + 1

    with ThreadPoolExecutor(max_workers=3) as pool:
        list(pool.map(_run_one, plan))

    if errors:
        summary = f"Done ({total} sims). {len(errors)} error(s):\n" + "\n".join(errors[:10])
        _update_task(tid, status="done", output=summary)
    else:
        _update_task(tid, status="done", output=f"All {total} simulations dispatched successfully.")


# ---------------------------------------------------------------------------
# Request models
# ---------------------------------------------------------------------------
class ChaosRequest(BaseModel):
    iterations: int = 5


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@router.get("/winrm-check")
def winrm_check():
    """Quick diagnostic: tries a hello-world WinRM connection to each known client."""
    results = {}
    clients = _get_windows_clients()
    for ip in clients:
        try:
            import winrm
            s = winrm.Session(
                target=f"http://{ip}:{WINRM_PORT}/wsman",
                auth=(WINRM_USER, WINRM_PASS),
                transport="ntlm",
                read_timeout_sec=10,
                operation_timeout_sec=8,
            )
            r = s.run_ps("Write-Output 'EDR_WINRM_OK'")
            results[ip] = "OK" if r.status_code == 0 else f"exit {r.status_code}: {r.std_err[:100]}"
        except ImportError:
            results[ip] = "ERROR: pywinrm not installed — run: pip install pywinrm"
            break
        except Exception as exc:
            results[ip] = f"ERROR: {type(exc).__name__}: {exc}"
    return {"winrm_user": WINRM_USER, "winrm_port": WINRM_PORT, "results": results}


@router.get("/", response_class=HTMLResponse)
def dashboard_ui():
    return HTMLResponse(content=DASHBOARD_HTML)


@router.post("/git-sync")
def trigger_git_sync():
    tid = _new_task()
    threading.Thread(target=_bg_git_sync, args=(tid,), daemon=True).start()
    return {"task_id": tid}


@router.post("/deploy")
def trigger_deploy():
    tid = _new_task()
    threading.Thread(target=_bg_deploy, args=(tid,), daemon=True).start()
    return {"task_id": tid}


@router.post("/chaos")
def trigger_chaos(req: ChaosRequest):
    clients = _get_windows_clients()
    viruses = list(VIRUS_MAP.keys())
    n = max(1, min(req.iterations, 50))

    plan = []
    for _ in range(n):
        target = random.choice(clients)
        virus  = random.choice(viruses)
        entry  = attack_log.log(target, virus)
        plan.append({"target_ip": target, "virus_script": virus, "id": entry["id"]})

    tid = _new_task()
    _update_task(tid, total=n, progress=0)
    threading.Thread(target=_bg_chaos, args=(tid, plan), daemon=True).start()
    return {"task_id": tid, "attack_count": n}


@router.get("/task/{task_id}")
def get_task_status(task_id: str):
    with _lock:
        return dict(_tasks.get(task_id, {"status": "unknown", "output": "", "progress": 0, "total": 1}))


@router.get("/attacks")
def get_attacks(limit: int = 500):
    return attack_log.get_all(limit=limit)


@router.post("/attacks/clear")
def clear_attacks():
    attack_log.clear()
    return {"cleared": True}


# ---------------------------------------------------------------------------
# Embedded HTML dashboard
# ---------------------------------------------------------------------------
DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>EDR C&C Dashboard</title>
<style>
  :root {
    --bg:      #0d1117;
    --surface: #161b22;
    --border:  #21262d;
    --green:   #3fb950;
    --red:     #f85149;
    --yellow:  #e3b341;
    --blue:    #58a6ff;
    --text:    #e6edf3;
    --muted:   #8b949e;
    --r:       6px;
    --font:    'Consolas', 'Monaco', 'Courier New', monospace;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { background: var(--bg); color: var(--text); font-family: var(--font); font-size: 13px; min-height: 100vh; }

  .header {
    background: var(--surface); border-bottom: 1px solid var(--border);
    padding: 12px 24px; display: flex; align-items: center;
    justify-content: space-between; position: sticky; top: 0; z-index: 100;
  }
  .header h1 { font-size: 17px; font-weight: 700; color: var(--green); letter-spacing: .5px; }
  .hdr-right { display: flex; gap: 20px; align-items: center; color: var(--muted); font-size: 12px; }
  .dot { display: inline-block; width: 8px; height: 8px; border-radius: 50%; background: var(--green);
    animation: pulse 2s infinite; margin-right: 4px; }
  @keyframes pulse { 0%,100%{opacity:1}50%{opacity:.2} }

  .main { padding: 20px 24px; }
  .panels { display: grid; grid-template-columns: repeat(3,1fr); gap: 16px; margin-bottom: 20px; }
  .panel { background: var(--surface); border: 1px solid var(--border); border-radius: var(--r); padding: 16px; }
  .ptitle { font-size: 10px; text-transform: uppercase; letter-spacing: 1.2px; color: var(--muted);
    margin-bottom: 14px; padding-bottom: 10px; border-bottom: 1px solid var(--border); }

  .btn {
    display: inline-flex; align-items: center; justify-content: center; gap: 6px;
    width: 100%; padding: 8px 14px; margin-bottom: 8px;
    border: 1px solid var(--border); border-radius: var(--r);
    background: transparent; color: var(--text); cursor: pointer;
    font-family: var(--font); font-size: 12px; transition: all .15s;
  }
  .btn:hover:not(:disabled) { border-color: var(--green); color: var(--green); background: rgba(63,185,80,.06); }
  .btn:disabled { opacity: .45; cursor: not-allowed; }
  .btn-g { border-color: var(--green); color: var(--green); }
  .btn-r { border-color: var(--red); color: var(--red); width: auto; padding: 5px 12px; margin: 0; }

  .task-out {
    margin-top: 8px; padding: 8px; background: var(--bg); border: 1px solid var(--border);
    border-radius: var(--r); font-size: 11px; color: var(--muted);
    min-height: 38px; max-height: 90px; overflow-y: auto; white-space: pre-wrap; word-break: break-all;
  }
  .iter-row { display: flex; align-items: center; gap: 8px; margin-bottom: 10px; }
  .iter-row label { font-size: 11px; color: var(--muted); white-space: nowrap; }
  .iter-row input {
    width: 70px; padding: 6px 10px; background: var(--bg); border: 1px solid var(--border);
    border-radius: var(--r); color: var(--text); font-family: var(--font); font-size: 13px; text-align: center;
  }
  .progress { height: 3px; background: var(--border); border-radius: 2px; margin-top: 8px; overflow: hidden; }
  .pbar { height: 100%; background: var(--green); width: 0%; transition: width .4s; }

  .stat { display: flex; justify-content: space-between; padding: 7px 0; border-bottom: 1px solid var(--border); font-size: 12px; }
  .stat:last-child { border-bottom: none; }
  .sl { color: var(--muted); }
  .sv { font-weight: 700; }
  .green { color: var(--green); }
  .red   { color: var(--red); }
  .yellow { color: var(--yellow); }

  .tsec { background: var(--surface); border: 1px solid var(--border); border-radius: var(--r); }
  .thead {
    display: flex; align-items: center; justify-content: space-between;
    padding: 12px 16px; border-bottom: 1px solid var(--border);
  }
  .thtitle { font-size: 10px; text-transform: uppercase; letter-spacing: 1.2px; color: var(--muted); }
  .thmeta { display: flex; align-items: center; gap: 14px; font-size: 11px; color: var(--muted); }

  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  thead th {
    text-align: left; padding: 8px 12px; font-size: 10px; text-transform: uppercase;
    letter-spacing: .5px; color: var(--muted); border-bottom: 1px solid var(--border); font-weight: 400;
  }
  tbody tr { border-bottom: 1px solid var(--border); transition: background .1s; }
  tbody tr:last-child { border-bottom: none; }
  tbody tr:hover { background: rgba(255,255,255,.02); }
  td { padding: 10px 12px; vertical-align: middle; }

  .tbadge { display: inline-block; padding: 2px 7px; border-radius: 3px; font-size: 10px;
    background: rgba(88,166,255,.1); border: 1px solid rgba(88,166,255,.3); color: var(--blue); }
  .sbadge { display: inline-flex; align-items: center; gap: 4px; padding: 3px 9px;
    border-radius: 10px; font-size: 11px; font-weight: 700; white-space: nowrap; }
  .sc { background: rgba(63,185,80,.1);  border: 1px solid rgba(63,185,80,.3);  color: var(--green); }
  .sm { background: rgba(248,81,73,.1);  border: 1px solid rgba(248,81,73,.3);  color: var(--red); }
  .sp { background: rgba(227,179,65,.1); border: 1px solid rgba(227,179,65,.3); color: var(--yellow); }

  .empty { text-align: center; padding: 48px; color: var(--muted); font-size: 12px; }

  #toasts { position: fixed; top: 68px; right: 20px; z-index: 1000; display: flex; flex-direction: column; gap: 8px; }
  .toast { padding: 10px 16px; border-radius: var(--r); font-size: 12px; max-width: 320px;
    border-left: 3px solid; animation: sIn .2s ease; background: var(--surface); }
  @keyframes sIn { from{transform:translateX(100%);opacity:0}to{transform:translateX(0);opacity:1} }
  .ts { border-color: var(--green); color: var(--green); }
  .te { border-color: var(--red);   color: var(--red); }
  .ti { border-color: var(--blue);  color: var(--blue); }

  .spin { display: inline-block; width: 11px; height: 11px; border: 2px solid transparent;
    border-top-color: currentColor; border-radius: 50%; animation: rot .7s linear infinite; }
  @keyframes rot { to{transform:rotate(360deg)} }
</style>
</head>
<body>

<header class="header">
  <h1>&#x1F6E1; EDR Command &amp; Control</h1>
  <div class="hdr-right">
    <span><span class="dot"></span>Live</span>
    <span id="clock">--:--:-- UTC</span>
    <span id="hdr-alrt">-- alerts</span>
  </div>
</header>

<div class="main">
  <div class="panels">

    <div class="panel">
      <div class="ptitle">&#x2699;&#xFE0F; Infrastructure</div>
      <button class="btn btn-g" id="b-sync" onclick="doSync()">&#x21BA; Git Sync</button>
      <button class="btn" id="b-deploy" onclick="doDeploy()">&#x2B06; Deploy Fleet</button>
      <div class="task-out" id="infra-out">Ready.</div>
    </div>

    <div class="panel">
      <div class="ptitle">&#x26A1; Chaos Engine</div>
      <div class="iter-row">
        <label>Iterations</label>
        <input type="number" id="n-iter" value="5" min="1" max="50"
          oninput="document.getElementById('ilbl').textContent='~'+this.value+' attacks'">
        <span id="ilbl" style="font-size:11px;color:var(--muted)">~5 attacks</span>
      </div>
      <button class="btn btn-g" id="b-chaos" onclick="doChaos()">&#x25B6; Run Simulation</button>
      <div class="progress"><div class="pbar" id="chaos-bar"></div></div>
      <div class="task-out" id="chaos-out">Ready.</div>
    </div>

    <div class="panel">
      <div class="ptitle">&#x1F4CA; Live Statistics</div>
      <div class="stat"><span class="sl">Attacks Launched</span><span class="sv" id="s-atk">0</span></div>
      <div class="stat"><span class="sl">Alerts in Store</span><span class="sv green" id="s-alrt">0</span></div>
      <div class="stat"><span class="sl">Caught</span><span class="sv green" id="s-c">0</span></div>
      <div class="stat"><span class="sl">Missed</span><span class="sv red" id="s-m">0</span></div>
      <div class="stat"><span class="sl">Pending</span><span class="sv yellow" id="s-p">0</span></div>
      <div class="stat"><span class="sl">Detection Rate</span><span class="sv green" id="s-r">&#x2014;</span></div>
    </div>

  </div>

  <div class="tsec">
    <div class="thead">
      <span class="thtitle">&#x1F52C; Detection Validation</span>
      <div class="thmeta">
        <span id="poll-ts">Polling every 5s</span>
        <button class="btn btn-r" onclick="clearLog()">Clear</button>
      </div>
    </div>
    <div id="empty-st" class="empty">No attack simulations yet. Use the Chaos Engine to begin.</div>
    <table id="vtab" style="display:none">
      <thead>
        <tr>
          <th>#</th><th>Time (UTC)</th><th>Target IP</th>
          <th>Technique</th><th>Script</th><th>Expected Detector</th><th>EDR Status</th>
        </tr>
      </thead>
      <tbody id="vtbody"></tbody>
    </table>
  </div>
</div>

<div id="toasts"></div>

<script>
var attacks = [];
var alerts  = [];
var WINDOW  = 600000; // 10-minute detection window

function tick() {
  var d = new Date();
  document.getElementById('clock').textContent =
    d.toUTCString().slice(17,25) + ' UTC';
}
setInterval(tick, 1000); tick();

function toast(msg, type) {
  var c = document.getElementById('toasts');
  var t = document.createElement('div');
  t.className = 'toast t' + (type||'i').charAt(0);
  t.textContent = msg;
  c.appendChild(t);
  setTimeout(function(){ t.remove(); }, 4500);
}

function pollTask(id, cb, bar) {
  var iv = setInterval(function() {
    fetch('/api/dashboard/task/' + id).then(function(r){ return r.json(); }).then(function(t) {
      if (bar && t.total > 0)
        bar.style.width = Math.round(t.progress / t.total * 100) + '%';
      if (t.status !== 'running') {
        clearInterval(iv);
        if (bar && t.status === 'done') bar.style.width = '100%';
        cb(t);
      }
    }).catch(function(){});
  }, 1200);
}

function doSync() {
  var btn = document.getElementById('b-sync');
  var out = document.getElementById('infra-out');
  btn.disabled = true;
  btn.innerHTML = '<span class="spin"></span> Syncing…';
  out.textContent = 'Running git pull origin main…';
  fetch('/api/dashboard/git-sync', {method:'POST'}).then(function(r){ return r.json(); }).then(function(j) {
    pollTask(j.task_id, function(t) {
      btn.disabled = false; btn.innerHTML = '&#x21BA; Git Sync';
      out.textContent = t.output || (t.status==='done' ? 'Done.' : 'Failed.');
      toast(t.status==='done' ? 'Git sync complete' : 'Git sync failed',
            t.status==='done' ? 's' : 'e');
    });
  }).catch(function(e) {
    btn.disabled = false; btn.innerHTML = '&#x21BA; Git Sync';
    out.textContent = 'Error: ' + e;
    toast('Could not reach backend', 'e');
  });
}

function doDeploy() {
  var btn = document.getElementById('b-deploy');
  var out = document.getElementById('infra-out');
  btn.disabled = true;
  btn.innerHTML = '<span class="spin"></span> Deploying…';
  out.textContent = 'Running Ansible deploy_agent.yml…';
  fetch('/api/dashboard/deploy', {method:'POST'}).then(function(r){ return r.json(); }).then(function(j) {
    pollTask(j.task_id, function(t) {
      btn.disabled = false; btn.innerHTML = '&#x2B06; Deploy Fleet';
      out.textContent = (t.output||'').slice(-600) || (t.status==='done' ? 'Done.' : 'Failed.');
      toast(t.status==='done' ? 'Fleet deployed' : 'Deployment failed',
            t.status==='done' ? 's' : 'e');
    });
  }).catch(function(e) {
    btn.disabled = false; btn.innerHTML = '&#x2B06; Deploy Fleet';
    out.textContent = 'Error: ' + e; toast('Could not reach backend', 'e');
  });
}

function doChaos() {
  var n   = parseInt(document.getElementById('n-iter').value) || 5;
  var btn = document.getElementById('b-chaos');
  var out = document.getElementById('chaos-out');
  var bar = document.getElementById('chaos-bar');
  btn.disabled = true;
  btn.innerHTML = '<span class="spin"></span> Running…';
  bar.style.width = '0%'; out.textContent = 'Launching ' + n + ' attack iterations…';
  toast('Chaos simulation started: ' + n + ' iterations', 'i');
  fetch('/api/dashboard/chaos', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({iterations: n})
  }).then(function(r){ return r.json(); }).then(function(j) {
    out.textContent = j.attack_count + ' attacks queued — running Ansible…';
    pollTask(j.task_id, function(t) {
      btn.disabled = false; btn.innerHTML = '&#x25B6; Run Simulation';
      out.textContent = t.output || 'Done.';
      toast(t.status==='done' ? j.attack_count + ' simulations complete' : 'Simulation failed',
            t.status==='done' ? 's' : 'e');
    }, bar);
  }).catch(function(e) {
    btn.disabled = false; btn.innerHTML = '&#x25B6; Run Simulation';
    out.textContent = 'Error: ' + e; toast('Chaos simulation failed', 'e');
  });
}

function clearLog() {
  if (!confirm('Clear attack log? EDR alerts are not affected.')) return;
  attacks = []; render();
  fetch('/api/dashboard/attacks/clear', {method:'POST'}).catch(function(){});
}

function getStatus(atk) {
  var atkMs = new Date(atk.timestamp).getTime();
  var now   = Date.now();
  var hit   = alerts.some(function(a) {
    var aMs = new Date(a.triggered_at).getTime();
    return a.detector === atk.expected_detector && aMs >= atkMs && aMs <= atkMs + WINDOW;
  });
  if (hit) return 'C';
  if (now > atkMs + WINDOW) return 'M';
  return 'P';
}

function badge(s) {
  if (s==='C') return '<span class="sbadge sc">&#x2705; CAUGHT</span>';
  if (s==='M') return '<span class="sbadge sm">&#x274C; MISSED</span>';
  return '<span class="sbadge sp">&#x23F3; PENDING</span>';
}

function pad2(n) { return String(n).padStart(2,'0'); }

function render() {
  var tbody = document.getElementById('vtbody');
  var empty = document.getElementById('empty-st');
  var table = document.getElementById('vtab');
  if (attacks.length === 0) {
    empty.style.display = 'block'; table.style.display = 'none'; return;
  }
  empty.style.display = 'none'; table.style.display = 'table';

  var caught=0, missed=0, pending=0;
  var sorted = attacks.slice().reverse();
  var rows = sorted.map(function(a, i) {
    var s  = getStatus(a);
    var ts = new Date(a.timestamp);
    var tf = pad2(ts.getUTCHours())+':'+pad2(ts.getUTCMinutes())+':'+pad2(ts.getUTCSeconds());
    if (s==='C') caught++; else if (s==='M') missed++; else pending++;
    return '<tr>'
      +'<td>'+(attacks.length-i)+'</td>'
      +'<td style="color:var(--muted)">'+tf+'</td>'
      +'<td><code>'+a.target_ip+'</code></td>'
      +'<td><span class="tbadge">'+a.technique+'</span></td>'
      +'<td style="color:var(--muted);font-size:11px">'+a.virus_script+'</td>'
      +'<td style="font-size:11px">'+a.expected_detector+'</td>'
      +'<td>'+badge(s)+'</td>'
      +'</tr>';
  });
  tbody.innerHTML = rows.join('');

  document.getElementById('s-atk').textContent = attacks.length;
  document.getElementById('s-c').textContent   = caught;
  document.getElementById('s-m').textContent   = missed;
  document.getElementById('s-p').textContent   = pending;
  var decided = caught + missed;
  document.getElementById('s-r').textContent   = decided > 0 ? Math.round(caught/decided*100)+'%' : '—';
}

function poll() {
  Promise.allSettled([
    fetch('/api/dashboard/attacks?limit=500').then(function(r){ return r.json(); }),
    fetch('/api/alerts?limit=1000').then(function(r){ return r.json(); })
  ]).then(function(res) {
    if (res[0].status==='fulfilled' && Array.isArray(res[0].value)) attacks = res[0].value;
    if (res[1].status==='fulfilled' && Array.isArray(res[1].value)) alerts  = res[1].value;

    document.getElementById('hdr-alrt').textContent = alerts.length + ' alerts';
    document.getElementById('s-alrt').textContent   = alerts.length;

    var now = new Date();
    document.getElementById('poll-ts').textContent =
      'Updated ' + pad2(now.getUTCHours())+':'+pad2(now.getUTCMinutes())+':'+pad2(now.getUTCSeconds())+' UTC';
    render();
  });
}

poll();
setInterval(poll, 5000);
</script>
</body>
</html>"""
