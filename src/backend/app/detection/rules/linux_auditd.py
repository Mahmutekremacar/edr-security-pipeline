"""
Linux (auditd) detection rules.

The Windows side is covered by Sysmon detectors; the Linux client streams
auditd events (event_type == "auditd") via linux/auditd_client.py. Those events
have a completely different shape (exe / exe_name / cwd / event_types / addr /
port ... at the top level, see schemas.logs.AuditLog), so the Sysmon detectors
never match them. These detectors close that gap.

They key primarily off `exe` (the absolute path of the executed binary), which
the real auditd agent reliably populates, so they fire on genuine Linux activity
as well as on the injected poisoned logs.
"""
from typing import Optional

from schemas.logs import PolymorphicLogEvent
from detection.base import BaseDetector
from detection.factory import DetectorFactory


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _is_auditd(event: PolymorphicLogEvent) -> bool:
    return getattr(event, "event_type", "") == "auditd"


def _exe_base(event: PolymorphicLogEvent) -> str:
    """Basename of the executed binary, lower-cased (e.g. /usr/bin/nc -> 'nc')."""
    exe = str(getattr(event, "exe", None) or "").strip()
    base = exe.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].lower()
    if not base or base == "unknown":
        base = str(getattr(event, "exe_name", None) or "").strip().lower()
    return base


def _blob(event: PolymorphicLogEvent) -> str:
    """All interesting string values of the event joined + lower-cased.

    Includes schema fields plus any auditd extras (proctitle, name, ...), since
    AuditLog is declared with extra='allow'.
    """
    parts = []
    for attr in ("exe", "exe_name", "cwd", "user_name",
                 "out_access_addr", "addr", "port", "event_types"):
        val = getattr(event, attr, None)
        if val is None:
            continue
        if isinstance(val, (list, tuple, set)):
            parts.extend(str(x) for x in val)
        else:
            parts.append(str(val))
    extra = getattr(event, "model_extra", None) or {}
    for val in extra.values():
        if isinstance(val, (list, tuple, set)):
            parts.extend(str(x) for x in val)
        else:
            parts.append(str(val))
    return " ".join(parts).lower()


# ---------------------------------------------------------------------------
# Detectors
# ---------------------------------------------------------------------------
@DetectorFactory.register
class LinuxReverseShellDetector(BaseDetector):
    name = "Linux Reverse Shell"
    severity = "critical"
    mitre_tactic = "execution"
    mitre_technique_id = "T1059.004"
    mitre_technique_name = "Unix Shell"

    _TOOLS = {"nc", "ncat", "netcat", "socat"}

    def describe(self) -> str:
        return "Flags netcat/socat execution or shells redirected to /dev/tcp (reverse shells)."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        if not _is_auditd(event):
            return None
        base = _exe_base(event)
        blob = _blob(event)
        if base in self._TOOLS:
            return self._hit(f"network/reverse-shell tool executed: {base}")
        if "/dev/tcp/" in blob or "/dev/udp/" in blob:
            return self._hit("interactive shell redirected to a network socket (reverse shell)")
        return None


@DetectorFactory.register
class LinuxCredentialAccessDetector(BaseDetector):
    name = "Linux Credential Access"
    severity = "critical"
    mitre_tactic = "credential-access"
    mitre_technique_id = "T1003.008"
    mitre_technique_name = "/etc/passwd and /etc/shadow"

    def describe(self) -> str:
        return "Detects access to /etc/shadow or use of credential-dumping tooling."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        if not _is_auditd(event):
            return None
        blob = _blob(event)
        if "/etc/shadow" in blob or "/etc/gshadow" in blob or _exe_base(event) == "unshadow":
            return self._hit("access to credential store /etc/shadow")
        return None


@DetectorFactory.register
class LinuxPersistenceDetector(BaseDetector):
    name = "Linux Persistence"
    severity = "high"
    mitre_tactic = "persistence"
    mitre_technique_id = "T1053.003"
    mitre_technique_name = "Cron / Startup"

    _LOCATIONS = (
        "/etc/cron", "/var/spool/cron", "/etc/systemd/system",
        "rc.local", "/etc/profile.d", ".bashrc", ".bash_profile",
        "authorized_keys",
    )

    def describe(self) -> str:
        return "Detects crontab edits and writes to cron/systemd/shell-init persistence locations."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        if not _is_auditd(event):
            return None
        if _exe_base(event) == "crontab":
            return self._hit("crontab modification (scheduled-task persistence)")
        blob = _blob(event)
        for loc in self._LOCATIONS:
            if loc in blob:
                return self._hit(f"write to persistence location: {loc}")
        return None


@DetectorFactory.register
class LinuxToolTransferDetector(BaseDetector):
    name = "Linux Tool Transfer"
    severity = "high"
    mitre_tactic = "command-and-control"
    mitre_technique_id = "T1105"
    mitre_technique_name = "Ingress Tool Transfer"

    _TOOLS = {"wget", "curl"}

    def describe(self) -> str:
        return "Flags wget/curl execution (remote payload / tool download)."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        if not _is_auditd(event):
            return None
        if _exe_base(event) in self._TOOLS:
            return self._hit(f"file-download tool executed: {_exe_base(event)}")
        return None


@DetectorFactory.register
class LinuxSuspiciousExecDetector(BaseDetector):
    name = "Linux Suspicious Execution"
    severity = "high"
    mitre_tactic = "execution"
    mitre_technique_id = "T1059.004"
    mitre_technique_name = "Unix Shell"

    _DIRS = ("/tmp/", "/dev/shm/", "/var/tmp/", "/run/shm/")

    def describe(self) -> str:
        return "Flags binaries executed from world-writable directories (/tmp, /dev/shm, ...)."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        if not _is_auditd(event):
            return None
        exe = str(getattr(event, "exe", None) or "").strip().lower()
        if any(exe.startswith(d) for d in self._DIRS):
            return self._hit(f"execution from world-writable directory: {exe}")
        return None
