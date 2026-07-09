"""
EDR Bubble Arena — a game-style visual front-end for the EDR pipeline.

This is a SEPARATE visualization from the C&C dashboard (api/dashboard.py).
It does NOT modify or replace the existing dashboard; it lives under its own
prefix and reuses the existing backend endpoints.

Routes (all under /api/arena/):
  GET /          -> landing page linking to both modes
  GET /live      -> LIVE mode: drives the real backend
                    (POST /api/dashboard/chaos, polls /attacks + /alerts)
  GET /sim       -> SIM  mode: fully client-side, every attack is caught
                    with flashy effects. No infrastructure required.

Visual concept (inspired by "agar.io"-style cell games):
  * one big central bubble  = the EDR server / detection brain
  * smaller bubbles around  = the client machines (.156 / .161 / .165)
  * dots flowing client->server, 24/7 = the live telemetry / log stream
  * red projectiles server->client     = attacks being launched
  * green shield burst on a client      = attack CAUGHT by a detector
  * red spikes + infection on a client  = attack MISSED
"""
import json
import os
import random
import urllib.request
from typing import Optional

from fastapi import APIRouter
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from services.attack_log import attack_log, VIRUS_MAP
from services.poison_logs import build_events, build_auditd_events, LINUX_VIRUSES

router = APIRouter(prefix="/arena", tags=["arena"])

# Fleet nodes: .156/.161/.165 = Windows clients, .177 = Linux client (auditd).
_KNOWN_CLIENTS = ["192.168.100.156", "192.168.100.161", "192.168.100.165", "192.168.100.177"]
_LINUX_NODE = "192.168.100.177"
# Windows attack scripts (Sysmon-shaped) — used for the three Windows clients.
_WINDOWS_VIRUSES = [
    "c2_beacon.py", "encoded_powershell.py", "registry_persistence.py",
    "lolbin_certutil.py", "defender_disable.py", "obfuscated_cmd.py",
    "lsass_access.py",
]
# Where to self-POST the poisoned logs — the backend's own ingest endpoint.
_SELF_URL = os.environ.get("EDR_SELF_URL", "http://127.0.0.1:8000")


def _post_ingest(client_id: str, events: list) -> int:
    """Send a batch to the real ingest endpoint, exactly like a client would."""
    url = f"{_SELF_URL}/api/ingest/json/{client_id}?hostname=poison-injector"
    body = json.dumps({"source": "PoisonInjector", "messages": events}).encode("utf-8")
    req = urllib.request.Request(
        url, data=body, headers={"Content-Type": "application/json"}, method="POST"
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        return resp.status


class InjectRequest(BaseModel):
    iterations: int = 5
    only_ip: Optional[str] = None   # if set, attack only this node (e.g. the Linux node)


@router.get("/", response_class=HTMLResponse)
def arena_index():
    return HTMLResponse(content=_INDEX_HTML)


@router.get("/live", response_class=HTMLResponse)
def arena_live():
    return HTMLResponse(content=_ARENA_HTML.replace("__ARENA_MODE__", "live"))


@router.get("/sim", response_class=HTMLResponse)
def arena_sim():
    return HTMLResponse(content=_ARENA_HTML.replace("__ARENA_MODE__", "sim"))


@router.post("/inject")
def inject_poisoned_logs(req: InjectRequest):
    """Launch N randomized attacks as PRE-POISONED LOGS (no WinRM / Sysmon needed).

    For each attack we log it to the attack store (so it shows up in /attacks and
    the arena can match it) and feed crafted events through the real ingest
    pipeline, which runs the genuine detectors and writes real alerts.

    Windows nodes (.156/.161/.165) get Sysmon-shaped events; the Linux node
    (.177) gets auditd-shaped events so it is realistic AND trips the Linux
    detectors instead of the (irrelevant) Sysmon ones.
    """
    n = max(1, min(req.iterations, 25))
    launched, errors = [], []
    for _ in range(n):
        ip = req.only_ip if req.only_ip else random.choice(_KNOWN_CLIENTS)
        if ip == _LINUX_NODE:
            script = random.choice(LINUX_VIRUSES)
            events = build_auditd_events(script)
        else:
            script = random.choice(_WINDOWS_VIRUSES)
            events = build_events(script, ip)
        if not events:
            continue
        attack_log.log(ip, script)            # record the attack
        try:
            _post_ingest(ip, events)          # drive the real detectors
            launched.append({"target_ip": ip, "virus_script": script})
        except Exception as exc:              # noqa: BLE001 — report, don't crash
            errors.append(f"{ip}/{script}: {type(exc).__name__}: {exc}")
    return {"injected": len(launched), "errors": errors[:10]}


# ---------------------------------------------------------------------------
# Landing page
# ---------------------------------------------------------------------------
_INDEX_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>EDR Bubble Arena</title>
<style>
  * { box-sizing:border-box; margin:0; padding:0; }
  body { min-height:100vh; display:flex; flex-direction:column; align-items:center;
    justify-content:center; gap:36px; font-family:'Segoe UI',system-ui,sans-serif;
    color:#e8f1ff; background:radial-gradient(circle at 50% 35%,#0e2a5c 0%,#071233 55%,#03081c 100%); }
  h1 { font-size:34px; letter-spacing:1px; font-weight:800;
    text-shadow:0 0 24px rgba(80,180,255,.5); }
  h1 .s { color:#2fe6c8; }
  p.sub { color:#8fb4e6; font-size:15px; margin-top:-22px; }
  .cards { display:flex; gap:28px; flex-wrap:wrap; justify-content:center; }
  a.card { text-decoration:none; width:300px; padding:28px; border-radius:18px;
    background:rgba(20,40,80,.5); border:1px solid rgba(110,170,255,.25);
    backdrop-filter:blur(6px); transition:transform .18s, box-shadow .18s, border-color .18s;
    color:#e8f1ff; display:block; }
  a.card:hover { transform:translateY(-6px); box-shadow:0 18px 50px rgba(0,0,0,.5);
    border-color:rgba(110,170,255,.6); }
  a.card .ico { font-size:40px; }
  a.card h2 { font-size:20px; margin:12px 0 8px; }
  a.live h2 { color:#ff6b6b; }
  a.sim  h2 { color:#2fe6c8; }
  a.card .d { font-size:13px; color:#9fc0ea; line-height:1.5; }
  a.card .tag { display:inline-block; margin-top:14px; font-size:11px; padding:4px 10px;
    border-radius:20px; background:rgba(255,255,255,.08); }
  .foot { color:#5f80b0; font-size:12px; }
</style>
</head>
<body>
  <div style="text-align:center">
    <h1>&#x1F9EB; EDR <span class="s">Bubble Arena</span></h1>
  </div>
  <p class="sub">Watch attacks fly at your fleet &mdash; and watch the EDR catch them.</p>
  <div class="cards">
    <a class="card live" href="/api/arena/live">
      <div class="ico">&#x1F4E1;</div>
      <h2>LIVE Arena</h2>
      <div class="d">Drives the real backend. Launches randomized attacks against the
        Windows clients via the Chaos Engine and visualizes real detections as they
        land in the alert store.</div>
      <div class="tag">real attacks &middot; real detections</div>
    </a>
    <a class="card sim" href="/api/arena/sim">
      <div class="ico">&#x2728;</div>
      <h2>SIM Arena</h2>
      <div class="d">Pure client-side simulation. Every attack is dramatically
        intercepted with flashy shield bursts &mdash; a 100%-catch showcase that needs
        no VMs, WinRM, or agents online.</div>
      <div class="tag">demo mode &middot; no infrastructure</div>
    </a>
  </div>
  <div class="foot">Existing C&amp;C dashboard is untouched &rarr; <a style="color:#7fa8e0" href="/api/dashboard/">/api/dashboard/</a></div>
</body>
</html>"""


# ---------------------------------------------------------------------------
# The arena itself — one template, parameterised by __ARENA_MODE__
# ---------------------------------------------------------------------------
_ARENA_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>EDR Arena</title>
<style>
  * { box-sizing:border-box; margin:0; padding:0; }
  html,body { width:100%; height:100%; overflow:hidden; background:#03081c;
    font-family:'Consolas','Segoe UI',monospace; color:#e8f1ff; }
  #cv { position:fixed; top:0; left:0; width:100vw; height:100vh; display:block; }

  .hud { position:fixed; pointer-events:none; z-index:10; }

  /* top bar */
  .top { top:0; left:0; right:0; padding:14px 20px; display:flex; align-items:center;
    justify-content:space-between;
    background:linear-gradient(180deg,rgba(3,8,28,.85),rgba(3,8,28,0)); }
  .top .ttl { font-size:18px; font-weight:800; letter-spacing:.5px;
    text-shadow:0 0 16px rgba(80,180,255,.5); }
  .top .ttl .m-live { color:#ff6b6b; } .top .ttl .m-sim { color:#2fe6c8; }
  .top .rt { display:flex; align-items:center; gap:18px; font-size:12px; color:#9fc0ea; }
  .badge { padding:3px 10px; border-radius:20px; font-weight:700; font-size:11px;
    border:1px solid; }
  .b-live { color:#ff6b6b; border-color:rgba(255,107,107,.5); background:rgba(255,107,107,.1); }
  .b-sim  { color:#2fe6c8; border-color:rgba(47,230,200,.5);  background:rgba(47,230,200,.1); }
  .dot { width:8px; height:8px; border-radius:50%; background:#3fe06b; display:inline-block;
    margin-right:5px; box-shadow:0 0 8px #3fe06b; animation:pls 1.6s infinite; }
  .dot.off { background:#ff5a5a; box-shadow:0 0 8px #ff5a5a; }
  @keyframes pls { 0%,100%{opacity:1} 50%{opacity:.25} }

  /* control panel (bottom-center) */
  .ctrl { left:50%; bottom:20px; transform:translateX(-50%); pointer-events:auto;
    display:flex; align-items:center; gap:12px; padding:12px 16px; border-radius:14px;
    background:rgba(12,26,54,.78); border:1px solid rgba(110,170,255,.25);
    backdrop-filter:blur(8px); box-shadow:0 10px 40px rgba(0,0,0,.5); }
  .ctrl label { font-size:11px; color:#9fc0ea; }
  .ctrl input[type=number] { width:62px; padding:7px 8px; text-align:center; font-family:inherit;
    font-size:14px; color:#fff; background:rgba(0,0,0,.35); border:1px solid rgba(110,170,255,.3);
    border-radius:8px; }
  .btn { font-family:inherit; font-size:13px; font-weight:700; cursor:pointer; color:#fff;
    padding:9px 18px; border-radius:9px; border:1px solid transparent; transition:.15s; }
  .btn:active { transform:translateY(1px); }
  .btn-fire { background:linear-gradient(180deg,#ff6b6b,#d83a3a); box-shadow:0 4px 16px rgba(216,58,58,.5); }
  .btn-fire:hover { filter:brightness(1.12); }
  .btn-fire:disabled { opacity:.5; cursor:not-allowed; filter:grayscale(.4); }
  .btn-inj { background:linear-gradient(180deg,#9b6bff,#6f3ad8); box-shadow:0 4px 16px rgba(111,58,216,.5); }
  .btn-inj:hover { filter:brightness(1.12); }
  .btn-inj:disabled { opacity:.5; cursor:not-allowed; filter:grayscale(.4); }
  .btn-gh { background:rgba(255,255,255,.06); border-color:rgba(110,170,255,.3); color:#cfe0fb; }
  .btn-gh:hover { background:rgba(255,255,255,.12); }
  .btn-gh.on { background:rgba(47,230,200,.16); border-color:#2fe6c8; color:#2fe6c8; }

  /* stats card (bottom-left) */
  .stats { left:20px; bottom:20px; width:188px; padding:14px 16px; border-radius:14px;
    background:rgba(12,26,54,.7); border:1px solid rgba(110,170,255,.2); backdrop-filter:blur(8px); }
  .stats .h { font-size:10px; letter-spacing:1.4px; text-transform:uppercase; color:#7f9fce;
    margin-bottom:10px; }
  .srow { display:flex; justify-content:space-between; align-items:baseline; padding:4px 0; font-size:12px; }
  .srow .l { color:#9fc0ea; } .srow .v { font-weight:800; font-size:15px; }
  .v-c{color:#3fe06b} .v-m{color:#ff5a5a} .v-p{color:#ffd24a} .v-r{color:#2fe6c8}
  .bar { height:6px; border-radius:4px; margin-top:10px; overflow:hidden; background:rgba(255,90,90,.25); }
  .bar > i { display:block; height:100%; width:100%; background:linear-gradient(90deg,#2fe6c8,#3fe06b);
    transition:width .5s; }

  /* event ticker (bottom-right) */
  .ticker { right:20px; bottom:20px; width:300px; max-height:208px; overflow:hidden;
    padding:12px 14px; border-radius:14px; background:rgba(12,26,54,.7);
    border:1px solid rgba(110,170,255,.2); backdrop-filter:blur(8px); }
  .ticker .h { font-size:10px; letter-spacing:1.4px; text-transform:uppercase; color:#7f9fce; margin-bottom:8px; }
  .ev { font-size:11.5px; line-height:1.5; padding:2px 0; white-space:nowrap; overflow:hidden;
    text-overflow:ellipsis; animation:slideIn .25s ease; }
  @keyframes slideIn { from{opacity:0;transform:translateX(12px)} to{opacity:1;transform:translateX(0)} }
  .ev .t { color:#5f80b0; } .ev.c { color:#7af0a0; } .ev.m { color:#ff8c8c; }
  .ev.p { color:#ffd98a; } .ev.i { color:#9fc0ea; }

  .switch { position:fixed; top:14px; right:50%; transform:translateX(50%); }
  a.swlink { pointer-events:auto; text-decoration:none; font-size:11px; color:#7f9fce;
    border:1px solid rgba(110,170,255,.25); padding:4px 10px; border-radius:20px; }
  a.swlink:hover { color:#cfe0fb; border-color:rgba(110,170,255,.6); }
</style>
</head>
<body>
<canvas id="cv"></canvas>

<div class="hud top">
  <div class="ttl">&#x1F9EB; EDR <span id="modeword"></span> Arena</div>
  <div class="rt">
    <span id="conn"><span class="dot" id="connDot"></span><span id="connTxt">online</span></span>
    <span id="clock">--:--:--</span>
    <span class="badge" id="modeBadge"></span>
  </div>
</div>

<div class="hud switch"><a class="swlink" id="swlink" href="#"></a></div>

<div class="hud stats">
  <div class="h">Detection Stats</div>
  <div class="srow"><span class="l">Launched</span><span class="v" id="s-l">0</span></div>
  <div class="srow"><span class="l">Caught</span><span class="v v-c" id="s-c">0</span></div>
  <div class="srow"><span class="l">Missed</span><span class="v v-m" id="s-m">0</span></div>
  <div class="srow"><span class="l">Pending</span><span class="v v-p" id="s-p">0</span></div>
  <div class="srow"><span class="l">Detection rate</span><span class="v v-r" id="s-r">&mdash;</span></div>
  <div class="bar"><i id="s-bar"></i></div>
</div>

<div class="hud ticker">
  <div class="h">Event Stream</div>
  <div id="evlist"></div>
</div>

<div class="hud ctrl">
  <label>Attacks</label>
  <input type="number" id="iter" value="5" min="1" max="40">
  <button class="btn btn-fire" id="fire">&#x1F525; <span id="firetxt">Launch Attack Wave</span></button>
  <button class="btn btn-inj" id="inject" style="display:none">&#x1F489; Inject Poisoned Logs</button>
  <button class="btn btn-gh" id="auto">&#x267B; Auto</button>
  <button class="btn btn-gh" id="reset">Reset</button>
</div>

<script>
(function(){
  "use strict";
  var MODE = "__ARENA_MODE__";   // 'live' or 'sim'

  // ---- techniques (mirror of VIRUS_MAP in attack_log.py) ----
  var TECHS = [
    {s:"c2_beacon.py",            t:"T1071",     d:"C2 Port Detector",              n:"C2 Beacon"},
    {s:"encoded_powershell.py",   t:"T1059.001", d:"Suspicious Command-Line",       n:"Encoded PowerShell"},
    {s:"registry_persistence.py", t:"T1547.001", d:"Registry Persistence",          n:"Registry Run-Key"},
    {s:"lolbin_certutil.py",      t:"T1105",     d:"LOLBIN Abuse Detector",         n:"certutil Download"},
    {s:"defender_disable.py",     t:"T1562.001", d:"AV / Defender Tampering",       n:"Defender Disable"},
    {s:"obfuscated_cmd.py",       t:"T1027",     d:"Obfuscated Command-Line",       n:"Obfuscated Cmd"},
    {s:"lsass_access.py",         t:"T1003.001", d:"LSASS Access / Credential Dump",n:"LSASS Dump"},
    {s:"linux_reverse_shell.sh",  t:"T1059.004", d:"Linux Reverse Shell",            n:"Linux Reverse Shell"},
    {s:"linux_cred_dump.sh",      t:"T1003.008", d:"Linux Credential Access",        n:"Linux Cred Dump"},
    {s:"linux_cron_persist.sh",   t:"T1053.003", d:"Linux Persistence",              n:"Linux Cron Persist"},
    {s:"linux_wget_payload.sh",   t:"T1105",     d:"Linux Tool Transfer",            n:"Linux Wget Payload"}
  ];
  // fleet nodes: .156/.161/.165 = Windows clients, .177 = Linux client (auditd)
  var KNOWN_IPS = ["192.168.100.156","192.168.100.161","192.168.100.165","192.168.100.177"];
  var LINUX_NODE = "192.168.100.177";   // attacked via injected auditd (WinRM can't reach it)
  var WINDOW = 600000; // 10-min detection window (matches dashboard)

  // ---- canvas ----
  var cv = document.getElementById("cv");
  var ctx = cv.getContext("2d");
  var W=0,H=0,cx=0,cy=0,acy=0, DPR = Math.min(window.devicePixelRatio||1, 2);
  function resize(){
    W = window.innerWidth; H = window.innerHeight;
    cv.width = W*DPR; cv.height = H*DPR;
    cv.style.width = W+"px"; cv.style.height = H+"px";
    ctx.setTransform(DPR,0,0,DPR,0,0);
    cx = W/2; cy = H/2; acy = H*0.46;  // arena raised so bottom IPs clear the HUD panels
    layout();
  }
  window.addEventListener("resize", resize);

  // ---- world state ----
  var server = {x:0,y:0,r:62,pulse:0,shield:0};
  var clients = [];     // bubble objects
  var byIp = {};
  var logs = [];        // telemetry particles (client -> server)
  var shots = [];       // attack projectiles (server -> client)
  var fx = [];          // explosions / shield rings
  var floats = [];      // floating text labels
  var bg = [];          // background bokeh
  var stats = {launched:0, caught:0, missed:0, pending:0};
  var simAlerts = 0;    // sim-mode alert tally shown on the EDR core
  var seen = {};        // live: attackId -> {status, bubble}
  var alertsArr = [], online = null;   // null until first poll resolves (live)
  var t0 = performance.now();

  function rand(a,b){ return a + Math.random()*(b-a); }
  function pick(a){ return a[(Math.random()*a.length)|0]; }
  function lerp(a,b,t){ return a+(b-a)*t; }

  function makeClient(ip,label){
    var b = {ip:ip, label:label, x:undefined, y:undefined, bx:0, by:0, r:40, baseR:40,
             logs:0, bob:rand(0,6.28), drift:rand(.4,.9),
             pending:0, infected:false, spikes:0, hit:0, hue:0};
    clients.push(b); if(ip) byIp[ip]=b; layout(); return b;
  }

  function layout(){
    server.x=cx; server.y=acy;
    var R = Math.min(W,H)*0.27;
    var n = Math.max(clients.length,1);
    clients.forEach(function(c,i){
      var a = -Math.PI/2 + i/n*Math.PI*2;
      c.bx = cx + Math.cos(a)*R;
      c.by = acy + Math.sin(a)*R;
      if(c.x===undefined){ c.x=c.bx; c.y=c.by; }
    });
  }

  // ---- background bokeh ----
  for(var i=0;i<46;i++) bg.push({x:Math.random(),y:Math.random(),r:rand(1,3.2),s:rand(.02,.08),o:rand(.05,.22)});

  // ---- event ticker ----
  function logEvent(txt, cls){
    var list = document.getElementById("evlist");
    var d = document.createElement("div");
    d.className = "ev " + (cls||"i");
    var now = new Date();
    var tm = String(now.getHours()).padStart(2,"0")+":"+String(now.getMinutes()).padStart(2,"0")+":"+String(now.getSeconds()).padStart(2,"0");
    d.innerHTML = '<span class="t">'+tm+'</span> '+txt;
    list.insertBefore(d, list.firstChild);
    while(list.children.length>9) list.removeChild(list.lastChild);
  }

  // ---- effects ----
  function shieldBurst(x,y,color,big){
    fx.push({type:"ring",x:x,y:y,r:8,max:(big?120:78),life:1,color:color});
    fx.push({type:"ring",x:x,y:y,r:4,max:(big?150:96),life:1,color:color,delay:.12});
    var n = big?34:22;
    for(var i=0;i<n;i++){
      var a=Math.random()*6.28, sp=rand(1.6,5.2);
      fx.push({type:"spark",x:x,y:y,vx:Math.cos(a)*sp,vy:Math.sin(a)*sp,life:1,color:color});
    }
  }
  function floatLabel(x,y,txt,color){
    floats.push({x:x,y:y,txt:txt,color:color,life:1,vy:-0.55});
  }

  // ---- spawn telemetry particle (the 24/7 logs) ----
  function spawnLog(){
    if(!clients.length) return;
    var c = pick(clients);
    logs.push({c:c, t:0, sp:rand(.012,.02), off:rand(-10,10), size:rand(1.4,2.6)});
  }

  // ---- launch an attack projectile ----
  function fireShot(bubble, tech, attackId){
    bubble.pending++;
    // sim travels much slower so each attack is easy to follow
    var sp = (MODE==="sim") ? rand(.0055,.008) : rand(.018,.026);
    shots.push({b:bubble, tech:tech, t:0, sp:sp, id:attackId, resolved:false, mode:MODE});
    server.pulse = 1;
  }

  // ====================================================================
  //  SIM MODE — fully client-side, every attack is caught
  // ====================================================================
  function simResolve(shot){
    var b = shot.b, tech = shot.tech;
    b.pending = Math.max(0,b.pending-1);
    b.hit = 1;
    stats.caught++;
    simAlerts++;                 // every caught attack raises the EDR alert count
    shieldBurst(b.x,b.y,"#3fe06b", true);
    floatLabel(b.x, b.y-b.r-10, "CAUGHT", "#7af0a0");
    floatLabel(b.x, b.y-b.r+8, tech.n, "#eafff0");
    floatLabel(b.x, b.y-b.r+24, tech.t, "#bfeccf");
    server.shield = 1; server.pulse = 1;
    logEvent("CAUGHT &middot; <b>"+tech.n+"</b> ("+tech.t+") on "+b.ip, "c");
    updateStats();
  }
  function simLaunch(n){
    for(var i=0;i<n;i++){
      (function(k){ setTimeout(function(){
        var b = pick(clients), tech = pick(TECHS);
        stats.launched++;
        fireShot(b, tech, null);
        logEvent("Launching <b>"+tech.n+"</b> ("+tech.t+") &rarr; "+b.ip, "p");
        updateStats();
      }, k*1300); })(i);   // slow cadence — one attack at a time
    }
  }

  // ====================================================================
  //  LIVE MODE — talk to the real backend
  // ====================================================================
  function statusOf(atk){
    var atkMs = Date.parse(atk.timestamp), now=Date.now();
    var hit = alertsArr.some(function(a){
      var aMs = Date.parse(a.triggered_at);
      return a.detector===atk.expected_detector && aMs>=atkMs && aMs<=atkMs+WINDOW;
    });
    if(hit) return "C";
    if(now > atkMs+WINDOW) return "M";
    return "P";
  }
  function bubbleForIp(ip){
    if(byIp[ip]) return byIp[ip];
    var label = (ip||"?").split(".").pop();
    return makeClient(ip, label);
  }
  function techForDetector(det){
    for(var i=0;i<TECHS.length;i++) if(TECHS[i].d===det) return TECHS[i];
    return {t:"?",d:det,n:det};
  }
  function pollLive(){
    Promise.allSettled([
      fetch("/api/dashboard/attacks?limit=300").then(function(r){return r.json();}),
      fetch("/api/alerts?limit=1000").then(function(r){return r.json();})
    ]).then(function(res){
      var ok = res[0].status==="fulfilled" && Array.isArray(res[0].value);
      setOnline(ok);
      if(res[1].status==="fulfilled" && Array.isArray(res[1].value)) alertsArr = res[1].value;
      if(!ok) return;
      var attacks = res[0].value;
      var sc=0,sm=0,sp=0;
      attacks.forEach(function(a){
        var st = statusOf(a);
        if(st==="C")sc++; else if(st==="M")sm++; else sp++;
        var prev = seen[a.id];
        var tech = techForDetector(a.expected_detector);
        if(!prev){
          // brand-new attack -> shoot a projectile
          var b = bubbleForIp(a.target_ip);
          fireShot(b, tech, a.id);
          logEvent("Attack <b>"+tech.n+"</b> &rarr; "+a.target_ip, "p");
          seen[a.id] = {status:st, bubble:b};
          if(st!=="P") resolveLive(a.id, st, tech); // already decided on first sight
        } else if(prev.status==="P" && st!=="P"){
          resolveLive(a.id, st, tech);
        }
      });
      stats.launched = attacks.length; stats.caught=sc; stats.missed=sm; stats.pending=sp;
      updateStats();
    });
  }
  function resolveLive(id, st, tech){
    var rec = seen[id]; if(!rec) return; rec.status = st;
    var b = rec.bubble; b.pending = Math.max(0,b.pending-1);
    if(st==="C"){
      b.hit=1; b.infected=false; b.spikes=0;
      shieldBurst(b.x,b.y,"#3fe06b", true); server.shield=1;
      floatLabel(b.x,b.y-b.r-6,"CAUGHT","#7af0a0"); floatLabel(b.x,b.y-b.r+14,tech.t,"#bfeccf");
      logEvent("CAUGHT &middot; <b>"+tech.n+"</b> on "+b.ip, "c");
    } else {
      b.infected=true; b.spikes=8;
      shieldBurst(b.x,b.y,"#ff5a5a", false);
      floatLabel(b.x,b.y-b.r-6,"MISSED","#ff8c8c");
      logEvent("MISSED &middot; <b>"+tech.n+"</b> on "+b.ip, "m");
    }
  }
  function liveLaunch(n){
    var fire = document.getElementById("fire");
    fire.disabled = true;
    logEvent("Requesting <b>"+n+"</b> attacks from Chaos Engine&hellip;", "i");
    fetch("/api/dashboard/chaos",{
      method:"POST", headers:{"Content-Type":"application/json"},
      body: JSON.stringify({iterations:n})
    }).then(function(r){return r.json();}).then(function(j){
      logEvent(j.attack_count+" attacks queued &middot; task "+j.task_id, "i");
      setTimeout(pollLive, 600);
      pollTask(j.task_id, function(){ fire.disabled=false; });
    }).catch(function(e){
      logEvent("Backend unreachable: "+e, "m"); setOnline(false); fire.disabled=false;
    });
    // WinRM cannot reach the Linux node — attack it via injected auditd logs
    fetch("/api/arena/inject",{
      method:"POST", headers:{"Content-Type":"application/json"},
      body: JSON.stringify({iterations:Math.max(1,Math.round(n/2)), only_ip:LINUX_NODE})
    }).then(function(r){return r.json();}).then(function(j){
      if(j && j.injected) logEvent("Linux "+LINUX_NODE+": "+j.injected+" auditd attack(s) injected", "i");
      setTimeout(pollLive, 700);
    }).catch(function(){});
  }
  function pollTask(id, done){
    var iv=setInterval(function(){
      fetch("/api/dashboard/task/"+id).then(function(r){return r.json();}).then(function(t){
        if(t.status!=="running"){ clearInterval(iv);
          logEvent("Chaos task "+id+": "+(t.output||t.status).slice(0,80), t.status==="done"?"i":"m");
          done&&done(); }
      }).catch(function(){ clearInterval(iv); done&&done(); });
    },1500);
  }
  function setOnline(ok){
    if(ok===online) return; online=ok;
    document.getElementById("connDot").className = "dot"+(ok?"":" off");
    document.getElementById("connTxt").textContent = ok?"backend online":"backend offline";
  }

  // ---- stats HUD ----
  function updateStats(){
    document.getElementById("s-l").textContent = stats.launched;
    document.getElementById("s-c").textContent = stats.caught;
    document.getElementById("s-m").textContent = stats.missed;
    document.getElementById("s-p").textContent = stats.pending;
    var decided = stats.caught + stats.missed;
    var rate = decided>0 ? Math.round(stats.caught/decided*100) : null;
    document.getElementById("s-r").textContent = rate===null ? "—" : rate+"%";
    document.getElementById("s-bar").style.width = (rate===null?100:rate)+"%";
  }

  // ====================================================================
  //  RENDER
  // ====================================================================
  function drawBubble(b, now){
    var bob = Math.sin(now*0.0011*b.drift + b.bob)*5;
    b.x = lerp(b.x, b.bx, .06);
    b.y = lerp(b.y, b.by + bob, .06);
    var hitPop = b.hit>0 ? b.hit*10 : 0;
    var r = b.r + hitPop + (b.pending>0?Math.sin(now*0.012)*3:0);

    // tendril + flowing handled separately; here draw the cell
    var infected = b.infected;
    var rim = infected ? "#ff5a5a" : (b.pending>0 ? "#ffd24a" : "#ff7a7a");
    var fill0 = infected ? "rgba(255,70,70,.30)" : "rgba(240,70,80,.26)";

    // spikes (infected)
    if(b.spikes>0){
      ctx.save(); ctx.translate(b.x,b.y);
      ctx.fillStyle = "rgba(255,70,70,.5)";
      for(var i=0;i<b.spikes;i++){
        var a = i/b.spikes*6.28 + now*0.0006;
        ctx.beginPath();
        ctx.moveTo(Math.cos(a-0.13)*r, Math.sin(a-0.13)*r);
        ctx.lineTo(Math.cos(a)*(r+12), Math.sin(a)*(r+12));
        ctx.lineTo(Math.cos(a+0.13)*r, Math.sin(a+0.13)*r);
        ctx.closePath(); ctx.fill();
      }
      ctx.restore();
    }

    // glow
    var g = ctx.createRadialGradient(b.x,b.y,r*0.2,b.x,b.y,r*1.6);
    g.addColorStop(0, infected?"rgba(255,80,80,.4)":"rgba(255,90,100,.32)");
    g.addColorStop(1, "rgba(255,90,100,0)");
    ctx.fillStyle=g; ctx.beginPath(); ctx.arc(b.x,b.y,r*1.6,0,6.2832); ctx.fill();

    // body
    var bg2 = ctx.createRadialGradient(b.x-r*.3,b.y-r*.35,r*.1,b.x,b.y,r);
    bg2.addColorStop(0,"rgba(255,150,160,.5)");
    bg2.addColorStop(1,fill0);
    ctx.fillStyle=bg2; ctx.beginPath(); ctx.arc(b.x,b.y,r,0,6.2832); ctx.fill();
    ctx.lineWidth=2.4; ctx.strokeStyle=rim; ctx.stroke();

    // pending shield ring
    if(b.pending>0){
      ctx.lineWidth=2; ctx.strokeStyle="rgba(255,210,74,"+(0.4+Math.sin(now*0.012)*0.3)+")";
      ctx.beginPath(); ctx.arc(b.x,b.y,r+6,0,6.2832); ctx.stroke();
    }
    // caught flash ring
    if(b.hit>0){
      ctx.lineWidth=3; ctx.strokeStyle="rgba(63,224,107,"+b.hit+")";
      ctx.beginPath(); ctx.arc(b.x,b.y,r+10*(1-b.hit)+6,0,6.2832); ctx.stroke();
      b.hit = Math.max(0, b.hit-0.02);
    }

    // marker triangle on top (game style)
    ctx.fillStyle = rim; ctx.beginPath();
    ctx.moveTo(b.x-6,b.y-r-2); ctx.lineTo(b.x+6,b.y-r-2); ctx.lineTo(b.x,b.y-r+6);
    ctx.closePath(); ctx.fill();

    // number + label
    ctx.fillStyle="#fff"; ctx.textAlign="center"; ctx.textBaseline="middle";
    ctx.font="700 "+Math.round(r*0.62)+"px Consolas,monospace";
    ctx.fillText(b.logs, b.x, b.y-2);
    // full IP address below the cell
    ctx.font="700 11px Consolas,monospace"; ctx.fillStyle="rgba(255,255,255,.9)";
    ctx.fillText(b.ip || (".."+b.label), b.x, b.y+r+15);
  }

  function drawServer(now){
    var s=server; s.x=cx; s.y=acy;
    var r = s.r + Math.sin(now*0.002)*3 + s.pulse*8;
    s.pulse = Math.max(0, s.pulse-0.03);

    // outer glow
    var g=ctx.createRadialGradient(s.x,s.y,r*.3,s.x,s.y,r*2.1);
    g.addColorStop(0,"rgba(47,230,200,.45)"); g.addColorStop(1,"rgba(47,230,200,0)");
    ctx.fillStyle=g; ctx.beginPath(); ctx.arc(s.x,s.y,r*2.1,0,6.2832); ctx.fill();

    // rotating shield ring
    ctx.save(); ctx.translate(s.x,s.y); ctx.rotate(now*0.0004);
    ctx.lineWidth=2; ctx.strokeStyle="rgba(47,230,200,"+(0.5+s.shield*0.5)+")";
    ctx.setLineDash([10,8]); ctx.beginPath(); ctx.arc(0,0,r+14,0,6.2832); ctx.stroke();
    ctx.setLineDash([]); ctx.restore();
    if(s.shield>0){
      ctx.lineWidth=3+6*s.shield; ctx.strokeStyle="rgba(63,224,107,"+s.shield+")";
      ctx.beginPath(); ctx.arc(s.x,s.y,r+20*(1-s.shield)+10,0,6.2832); ctx.stroke();
      s.shield=Math.max(0,s.shield-0.02);
    }

    // body
    var bg2=ctx.createRadialGradient(s.x-r*.3,s.y-r*.35,r*.1,s.x,s.y,r);
    bg2.addColorStop(0,"rgba(170,255,240,.6)"); bg2.addColorStop(1,"rgba(20,160,150,.5)");
    ctx.fillStyle=bg2; ctx.beginPath(); ctx.arc(s.x,s.y,r,0,6.2832); ctx.fill();
    ctx.lineWidth=3; ctx.strokeStyle="#2fe6c8"; ctx.stroke();

    ctx.fillStyle="#04201d"; ctx.textAlign="center"; ctx.textBaseline="middle";
    ctx.font="800 22px Consolas,monospace"; ctx.fillText("EDR", s.x, s.y-6);
    ctx.font="700 13px Consolas,monospace"; ctx.fillStyle="#063b35";
    var alertCount = (MODE==="sim") ? simAlerts : alertsArr.length;
    ctx.fillText(alertCount+" alerts", s.x, s.y+14);
  }

  function curvePoint(ax,ay,bx,by,t){
    var mx=(ax+bx)/2, my=(ay+by)/2;
    var nx=-(by-ay), ny=(bx-ax), L=Math.hypot(nx,ny)||1;
    var bend=28; mx+=nx/L*bend; my+=ny/L*bend;
    var u=1-t;
    return { x:u*u*ax+2*u*t*mx+t*t*bx, y:u*u*ay+2*u*t*my+t*t*by };
  }

  function frame(now){
    ctx.clearRect(0,0,W,H);
    // bg gradient
    var bgg=ctx.createRadialGradient(cx,cy*0.8,80,cx,cy,Math.max(W,H)*0.75);
    bgg.addColorStop(0,"#0e2a5c"); bgg.addColorStop(.55,"#071233"); bgg.addColorStop(1,"#03081c");
    ctx.fillStyle=bgg; ctx.fillRect(0,0,W,H);
    // bokeh
    bg.forEach(function(p){ p.y-=p.s*0.002; if(p.y<0)p.y=1;
      ctx.fillStyle="rgba(150,200,255,"+p.o+")";
      ctx.beginPath(); ctx.arc(p.x*W,p.y*H,p.r,0,6.2832); ctx.fill(); });

    // tendrils server<->client
    ctx.lineWidth=1;
    clients.forEach(function(c){
      ctx.strokeStyle = c.infected ? "rgba(255,90,90,.30)" : "rgba(160,200,255,.22)";
      ctx.beginPath();
      for(var t=0;t<=1.001;t+=0.05){ var p=curvePoint(server.x,server.y,c.x,c.y,t);
        if(t===0) ctx.moveTo(p.x,p.y); else ctx.lineTo(p.x,p.y); }
      ctx.stroke();
    });

    // telemetry particles (client -> server)
    for(var i=logs.length-1;i>=0;i--){
      var lp=logs[i]; lp.t+=lp.sp;
      var p=curvePoint(lp.c.x,lp.c.y,server.x,server.y,lp.t);
      if(lp.t>=1){ lp.c.logs++; server.pulse=Math.max(server.pulse,.25);
        fx.push({type:"spark",x:server.x,y:server.y,vx:rand(-.6,.6),vy:rand(-.6,.6),life:.6,color:"#9fe8ff"});
        logs.splice(i,1); continue; }
      ctx.fillStyle="rgba(180,230,255,"+(0.5+0.5*Math.sin(lp.t*3.14))+")";
      ctx.beginPath(); ctx.arc(p.x,p.y,lp.size,0,6.2832); ctx.fill();
    }

    // bubbles + server
    clients.forEach(function(c){ drawBubble(c, now); });
    drawServer(now);

    // attack projectiles (server -> client)
    for(var j=shots.length-1;j>=0;j--){
      var sh=shots[j]; sh.t+=sh.sp;
      var sp2=curvePoint(server.x,server.y,sh.b.x,sh.b.y,sh.t);
      if(sh.t>=1){
        if(!sh.resolved){ sh.resolved=true; if(MODE==="sim") simResolve(sh); }
        shots.splice(j,1); continue;
      }
      // trail
      for(var k=0;k<5;k++){ var tt=Math.max(0,sh.t-k*0.03); var tp=curvePoint(server.x,server.y,sh.b.x,sh.b.y,tt);
        ctx.fillStyle="rgba(255,"+(90-k*12)+","+(70-k*10)+","+(0.5-k*0.09)+")";
        ctx.beginPath(); ctx.arc(tp.x,tp.y,6-k,0,6.2832); ctx.fill(); }
      ctx.fillStyle="#fff"; ctx.beginPath(); ctx.arc(sp2.x,sp2.y,3,0,6.2832); ctx.fill();
      // attack name riding along with the projectile
      ctx.fillStyle="rgba(255,225,225,.95)"; ctx.font="700 11px Consolas,monospace"; ctx.textAlign="center";
      ctx.fillText(sh.tech.n+" ("+sh.tech.t+")", sp2.x, sp2.y-11);
    }

    // fx
    for(var f=fx.length-1;f>=0;f--){
      var e=fx[f];
      if(e.type==="ring"){
        if(e.delay>0){ e.delay-=0.016; }
        else { e.r += (e.max-e.r)*0.10; e.life-=0.03; }
        ctx.lineWidth=3*e.life+0.5;
        ctx.strokeStyle = hexA(e.color, Math.max(0,e.life));
        ctx.beginPath(); ctx.arc(e.x,e.y,e.r,0,6.2832); ctx.stroke();
        if(e.life<=0) fx.splice(f,1);
      } else {
        e.x+=e.vx; e.y+=e.vy; e.vx*=.96; e.vy*=.96; e.life-=0.025;
        ctx.fillStyle=hexA(e.color,Math.max(0,e.life));
        ctx.beginPath(); ctx.arc(e.x,e.y,2.3*e.life+0.5,0,6.2832); ctx.fill();
        if(e.life<=0) fx.splice(f,1);
      }
    }

    // floating labels
    for(var q=floats.length-1;q>=0;q--){
      var fl=floats[q]; fl.y+=fl.vy; fl.life-=0.012;
      ctx.globalAlpha=Math.max(0,fl.life); ctx.fillStyle=fl.color;
      ctx.textAlign="center"; ctx.font="700 14px Consolas,monospace";
      ctx.fillText(fl.txt, fl.x, fl.y); ctx.globalAlpha=1;
      if(fl.life<=0) floats.splice(q,1);
    }

    requestAnimationFrame(frame);
  }

  function hexA(hex, a){
    if(hex[0]!=="#") return hex;
    var n=parseInt(hex.slice(1),16), r=(n>>16)&255,g=(n>>8)&255,b=n&255;
    return "rgba("+r+","+g+","+b+","+a+")";
  }

  // ---- clock ----
  setInterval(function(){
    var d=new Date();
    document.getElementById("clock").textContent =
      String(d.getHours()).padStart(2,"0")+":"+String(d.getMinutes()).padStart(2,"0")+":"+String(d.getSeconds()).padStart(2,"0");
  },1000);

  // ====================================================================
  //  WIRE UP MODE
  // ====================================================================
  function setupMode(){
    var word=document.getElementById("modeword"), badge=document.getElementById("modeBadge"),
        sw=document.getElementById("swlink"), firetxt=document.getElementById("firetxt");
    if(MODE==="live"){
      word.innerHTML='<span class="m-live">LIVE</span>';
      badge.className="badge b-live"; badge.textContent="LIVE / REAL";
      sw.textContent="Switch to SIM ✨"; sw.href="/api/arena/sim";
      firetxt.textContent="Launch Real Attacks (WinRM)";
      document.getElementById("inject").style.display="";   // poisoned-log path
      document.getElementById("connTxt").textContent="connecting…";
      document.title="EDR LIVE Arena";
    } else {
      word.innerHTML='<span class="m-sim">SIM</span>';
      badge.className="badge b-sim"; badge.textContent="SIM / DEMO";
      sw.textContent="Switch to LIVE"; sw.href="/api/arena/live";
      firetxt.textContent="Launch Attack Wave";
      document.title="EDR SIM Arena";
    }
  }

  function seedClients(){
    if(MODE==="sim"){
      KNOWN_IPS.forEach(function(ip){ makeClient(ip, ip.split(".").pop()); });
    } else {
      KNOWN_IPS.forEach(function(ip){ makeClient(ip, ip.split(".").pop()); });
      // enrich with whatever the backend knows
      fetch("/api/clients").then(function(r){return r.json();}).then(function(list){
        if(Array.isArray(list)) list.forEach(function(c){
          var lbl=(c.client_id||c.hostname||"?");
          // attach log counts to existing bubbles if we can; else add new
          if(typeof c.logs_received==="number" && clients[0]) clients[0].logs=Math.max(clients[0].logs,c.logs_received);
        });
      }).catch(function(){});
    }
  }

  // controls
  document.getElementById("fire").addEventListener("click", function(){
    var n=Math.max(1,Math.min(40, parseInt(document.getElementById("iter").value)||5));
    if(MODE==="sim") simLaunch(n); else liveLaunch(n);
  });
  document.getElementById("inject").addEventListener("click", function(){
    var n=Math.max(1,Math.min(25, parseInt(document.getElementById("iter").value)||5));
    var b=this; b.disabled=true;
    logEvent("Injecting <b>"+n+"</b> poisoned log set(s) &rarr; real detectors&hellip;", "i");
    fetch("/api/arena/inject",{
      method:"POST", headers:{"Content-Type":"application/json"},
      body: JSON.stringify({iterations:n})
    }).then(function(r){return r.json();}).then(function(j){
      logEvent("Injected <b>"+j.injected+"</b> attacks &mdash; alerts incoming", "i");
      if(j.errors && j.errors.length) logEvent("Inject errors: "+j.errors[0], "m");
      setTimeout(pollLive, 500); b.disabled=false;
    }).catch(function(e){ logEvent("Inject failed: "+e, "m"); b.disabled=false; });
  });
  var autoOn=false, autoIv=null;
  document.getElementById("auto").addEventListener("click", function(){
    autoOn=!autoOn; this.classList.toggle("on", autoOn);
    if(autoOn){
      logEvent("Auto-attack engaged", "i");
      autoIv=setInterval(function(){ if(MODE==="sim") simLaunch(1); else liveLaunch(1); },
                         MODE==="sim"?4000:9000);
    } else { clearInterval(autoIv); logEvent("Auto-attack disengaged","i"); }
  });
  document.getElementById("reset").addEventListener("click", function(){
    stats={launched:0,caught:0,missed:0,pending:0}; simAlerts=0; seen={}; shots=[]; fx=[]; floats=[];
    clients.forEach(function(c){ c.infected=false; c.spikes=0; c.pending=0; c.hit=0; c.logs=0; });
    updateStats(); logEvent("Arena reset","i");
    if(MODE==="live") fetch("/api/dashboard/attacks/clear",{method:"POST"}).catch(function(){});
  });

  // ---- boot ----
  setupMode();
  resize();
  seedClients();
  updateStats();
  logEvent(MODE==="live" ? "LIVE arena ready &mdash; backend driven" : "SIM arena ready &mdash; demo mode", "i");
  setInterval(spawnLog, 130);             // 24/7 telemetry
  if(MODE==="live"){ pollLive(); setInterval(pollLive, 3000); }
  requestAnimationFrame(frame);
})();
</script>
</body>
</html>"""
