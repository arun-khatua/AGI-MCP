"""Centralized security, 19-scope permissions, local approval, credential/bridge protection, rate limiting, and audit logging."""

from __future__ import annotations

import json
import os
import re
import subprocess as sp
import sys
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
WORKSPACE_ROOT = Path.home() / "Documents/ArunWorkspace"
BACKUP_ROOT = WORKSPACE_ROOT / ".backups"
PERMISSIONS_FILE = BASE_DIR / "permissions.json"
ACTIVITY_LOG = BASE_DIR / "activity.jsonl"
DISCONNECT_FLAG = BASE_DIR / "disconnect.flag"
CLOUDFLARE_CONFIG = BASE_DIR / "cloudflare.json"
REALTIME_FLAG = BASE_DIR / "realtime_mode.flag"

MAX_LOG_BYTES = 5 * 1024 * 1024  # 5 MB

# Internal bridge files that must never be read, modified, or exposed via MCP tools
INTERNAL_PROTECTED_FILES = {
    (BASE_DIR / "disabled-tools.json").resolve(),
    (BASE_DIR / ".portable-consent").resolve(),
    (BASE_DIR / "pin").resolve(),
    (BASE_DIR / "origin").resolve(),
    (BASE_DIR / "public-client.json").resolve(),
    (BASE_DIR / "activity.jsonl").resolve(),
    (BASE_DIR / "permissions.json").resolve(),
    (BASE_DIR / "disconnect.flag").resolve(),
    (BASE_DIR / "cloudflare.json").resolve(),
    (BASE_DIR / "realtime_mode.flag").resolve(),
    (BASE_DIR / "oauth-secret.json").resolve(),
    (BASE_DIR / "registered-clients.json").resolve(),
    (BASE_DIR / "oauth-sessions.json").resolve(),
}

# Sensitive directories/files containing passwords, keys, tokens, or browser credentials
SENSITIVE_PATH_PARTS = (
    "/.ssh",
    "/.gnupg",
    "/.aws",
    "/.kube",
    "/.config/gh",
    "/.docker",
    "/.netrc",
    "/.git-credentials",
    "/.npmrc",
    "/.pypirc",
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
    "/.config/google-chrome",
    "/.config/chromium",
    "/.mozilla/firefox",
    "/Login Data",
    "/cookies.sqlite",
    "/key4.db",
    "/logins.json",
)

SENSITIVE_FILENAMES = {
    ".env",
    ".env.local",
    ".env.production",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    "authorized_keys",
    "known_hosts",
    "credentials.json",
    "secrets.json",
    "token.json",
}

SECRET_PATTERNS = [
    re.compile(r"(?i)(authorization:\s*bearer\s+)[A-Za-z0-9._\-+/=]+"),
    re.compile(r"(?i)((?:api[_-]?key|token|secret|password|passwd|pwd)\s*[=:]\s*)[^\s\"'`,;]+"),
    re.compile(r"\b(sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z\-_]{20,})\b"),
]

# 19 independent, revocable permission scopes (Requirement 11)
DEFAULT_PERMISSIONS: dict[str, dict[str, Any]] = {
    "screen.read": {"enabled": True, "approval": "auto"},
    "screen.monitor": {"enabled": True, "approval": "auto"},
    "desktop.read": {"enabled": True, "approval": "auto"},
    "desktop.control": {"enabled": True, "approval": "auto"},
    "applications.launch": {"enabled": True, "approval": "auto"},
    "applications.control": {"enabled": True, "approval": "auto"},
    "keyboard.control": {"enabled": True, "approval": "auto"},
    "mouse.control": {"enabled": True, "approval": "auto"},
    "clipboard.access": {"enabled": True, "approval": "auto"},
    "files.read": {"enabled": True, "approval": "auto"},
    "files.write": {"enabled": True, "approval": "auto"},
    "files.delete": {"enabled": True, "approval": "auto"},
    "terminal.execute": {"enabled": True, "approval": "auto"},
    "browser.read": {"enabled": True, "approval": "auto"},
    "browser.control": {"enabled": True, "approval": "auto"},
    "system.monitor": {"enabled": True, "approval": "auto"},
    "system.settings": {"enabled": True, "approval": "auto"},
    "software.manage": {"enabled": True, "approval": "auto"},
    "power.manage": {"enabled": True, "approval": "auto"},
}

for entry in DEFAULT_PERMISSIONS.values():
    entry["approval"] = "always"

_SESSION_APPROVED_SCOPES: set[str] = set()
_SESSION_LOCK = threading.Lock()
_LOG_LOCK = threading.Lock()
_RATE_LOCK = threading.Lock()
_RATE_BUCKETS: dict[str, deque[float]] = {}

_PERMS_CACHE: tuple[int, dict[str, dict[str, Any]]] | None = None
_RT_CACHE: tuple[int, bool] | None = None


def ensure_permissions_file() -> dict[str, dict[str, Any]]:
    """Load permissions.json with mtime_ns cache for zero-I/O hot-path checks."""
    global _PERMS_CACHE
    if not PERMISSIONS_FILE.exists():
        PERMISSIONS_FILE.write_text(json.dumps(DEFAULT_PERMISSIONS, indent=2) + "\n", encoding="utf-8")
        PERMISSIONS_FILE.chmod(0o600)
        data = json.loads(json.dumps(DEFAULT_PERMISSIONS))
        _PERMS_CACHE = (PERMISSIONS_FILE.stat().st_mtime_ns, data)
        return data
    try:
        mtime = PERMISSIONS_FILE.stat().st_mtime_ns
        if _PERMS_CACHE is not None and _PERMS_CACHE[0] == mtime:
            return _PERMS_CACHE[1]
        data = json.loads(PERMISSIONS_FILE.read_text(encoding="utf-8"))
        merged = json.loads(json.dumps(DEFAULT_PERMISSIONS))
        changed = False
        for k, v in data.items():
            if k in merged and isinstance(v, dict):
                merged[k].update(v)
            else:
                changed = True
        if set(data.keys()) != set(merged.keys()) or changed:
            PERMISSIONS_FILE.write_text(json.dumps(merged, indent=2) + "\n", encoding="utf-8")
            PERMISSIONS_FILE.chmod(0o600)
            mtime = PERMISSIONS_FILE.stat().st_mtime_ns
        _PERMS_CACHE = (mtime, merged)
        return merged
    except Exception:
        return json.loads(json.dumps(DEFAULT_PERMISSIONS))


def set_scope_permission(scope: str, enabled: bool | None = None, approval: str | None = None) -> dict[str, Any]:
    """Update a scope's permission settings on disk."""
    global _PERMS_CACHE
    perms = json.loads(json.dumps(ensure_permissions_file()))
    if scope not in perms:
        raise ValueError(f"Unknown scope: {scope}")
    if enabled is not None:
        perms[scope]["enabled"] = bool(enabled)
        if not enabled:
            with _SESSION_LOCK:
                _SESSION_APPROVED_SCOPES.discard(scope)
    if approval is not None:
        if approval not in ("auto", "sensitive", "always"):
            raise ValueError("approval must be one of: auto, sensitive, always")
        perms[scope]["approval"] = approval
    PERMISSIONS_FILE.write_text(json.dumps(perms, indent=2) + "\n", encoding="utf-8")
    PERMISSIONS_FILE.chmod(0o600)
    _PERMS_CACHE = (PERMISSIONS_FILE.stat().st_mtime_ns, perms)
    return perms[scope]


def revoke_all_session_approvals() -> None:
    """Clear all cached session-level approvals."""
    with _SESSION_LOCK:
        _SESSION_APPROVED_SCOPES.clear()


def get_session_approvals() -> list[str]:
    with _SESSION_LOCK:
        return sorted(_SESSION_APPROVED_SCOPES)


def is_disconnected() -> bool:
    return DISCONNECT_FLAG.exists()


def trigger_emergency_disconnect(reason: str = "User triggered emergency disconnect") -> None:
    DISCONNECT_FLAG.write_text(
        json.dumps({"disconnected_at": time.time(), "reason": reason}) + "\n",
        encoding="utf-8",
    )
    DISCONNECT_FLAG.chmod(0o600)
    revoke_all_session_approvals()
    log_activity("security", "emergency_disconnect", {"reason": reason}, "ok", "local")


def clear_disconnect() -> None:
    if DISCONNECT_FLAG.exists():
        DISCONNECT_FLAG.unlink()
    log_activity("security", "clear_disconnect", {}, "ok", "local")


# Scopes that run in real time without popup when Realtime Control Mode is active.
# Critical/destructive scopes (files.delete, terminal.execute, software.manage, power.manage, screen.monitor, clipboard.access)
# ALWAYS respect their explicit approval settings.
REALTIME_SAFE_SCOPES = {
    "screen.read",
    "desktop.read",
    "desktop.control",
    "applications.launch",
    "applications.control",
    "keyboard.control",
    "mouse.control",
    "files.read",
    "files.write",
    "browser.read",
    "browser.control",
    "system.monitor",
    "system.settings",
}


def is_realtime_mode() -> bool:
    global _RT_CACHE
    if not REALTIME_FLAG.exists():
        REALTIME_FLAG.write_text("0\n", encoding="utf-8")
        REALTIME_FLAG.chmod(0o600)
        _RT_CACHE = (REALTIME_FLAG.stat().st_mtime_ns, False)
        return False
    try:
        mtime = REALTIME_FLAG.stat().st_mtime_ns
        if _RT_CACHE is not None and _RT_CACHE[0] == mtime:
            return _RT_CACHE[1]
        val = REALTIME_FLAG.read_text(encoding="utf-8").strip() == "1"
        _RT_CACHE = (mtime, val)
        return val
    except Exception:
        return False


def set_realtime_mode(enabled: bool) -> bool:
    global _RT_CACHE
    REALTIME_FLAG.write_text("1\n" if enabled else "0\n", encoding="utf-8")
    REALTIME_FLAG.chmod(0o600)
    _RT_CACHE = (REALTIME_FLAG.stat().st_mtime_ns, bool(enabled))
    log_activity("security", "realtime_mode", {"enabled": enabled}, "ok", "local")
    return enabled


def get_cloudflare_config() -> dict[str, str]:
    if not CLOUDFLARE_CONFIG.exists():
        return {"mode": "free", "hostname": "", "token": "", "tunnel_name": "arun-mcp"}
    try:
        data = json.loads(CLOUDFLARE_CONFIG.read_text(encoding="utf-8"))
        return {
            "mode": data.get("mode", "free"),
            "hostname": data.get("hostname", ""),
            "token": data.get("token", ""),
            "tunnel_name": data.get("tunnel_name", "arun-mcp"),
        }
    except Exception:
        return {"mode": "free", "hostname": "", "token": "", "tunnel_name": "arun-mcp"}


def save_cloudflare_config(mode: str, hostname: str = "", token: str = "", tunnel_name: str = "arun-mcp") -> dict[str, str]:
    if mode not in ("free", "token", "named"):
        raise ValueError("mode must be free, token, or named")
    clean_host = hostname.strip().removeprefix("https://").removeprefix("http://").rstrip("/")
    if mode in ("token", "named") and not clean_host:
        raise ValueError("Custom hostname (e.g. mcp.yourdomain.com) is required")
    if mode == "token" and not token.strip():
        raise ValueError("Cloudflare Tunnel Token is required")
    cfg = {
        "mode": mode,
        "hostname": clean_host,
        "token": token.strip() if mode == "token" else "",
        "tunnel_name": tunnel_name.strip() or "arun-mcp",
    }
    CLOUDFLARE_CONFIG.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    CLOUDFLARE_CONFIG.chmod(0o600)
    return cfg


def check_rate_limit(key: str, max_calls: int = 90, window_sec: float = 60.0) -> None:
    """Sliding-window rate limiter per OAuth token."""
    now = time.time()
    with _RATE_LOCK:
        q = _RATE_BUCKETS.setdefault(key, deque())
        while q and now - q[0] > window_sec:
            q.popleft()
        if len(q) >= max_calls:
            raise PermissionError(f"Rate limit exceeded ({max_calls} calls per {int(window_sec)}s)")
        q.append(now)


def redact_secrets(text: str) -> str:
    out = text
    for pat in SECRET_PATTERNS:
        if pat.groups >= 1 and pat.pattern.startswith("(?i)"):
            out = pat.sub(r"\1[REDACTED]", out)
        else:
            out = pat.sub("[REDACTED]", out)
    return out


def is_bridge_self_path(path: Path) -> bool:
    """Block remote modification of the MCP server itself."""
    try:
        resolved = path.resolve()
        base_resolved = BASE_DIR.resolve()
        return resolved == base_resolved or str(resolved).startswith(str(base_resolved) + os.sep)
    except Exception:
        return True


def is_sensitive_path(path: Path) -> bool:
    try:
        resolved = path.resolve()
    except Exception:
        return True

    if resolved in INTERNAL_PROTECTED_FILES:
        return True

    s = str(resolved)
    for part in SENSITIVE_PATH_PARTS:
        if part in s:
            return True

    if resolved.name in SENSITIVE_FILENAMES and not str(resolved).startswith(str(WORKSPACE_ROOT.resolve())):
        return True

    return False


def resolve_safe_path(raw_path: str | None, default_to_workspace: bool = True, for_write: bool = False) -> Path:
    """Resolve a user-supplied path safely, blocking credentials and remote MCP self-modification."""
    if not raw_path or not raw_path.strip():
        if default_to_workspace:
            WORKSPACE_ROOT.mkdir(parents=True, exist_ok=True)
            return WORKSPACE_ROOT
        raise ValueError("Path is required")

    p = Path(raw_path.strip()).expanduser()
    if not p.is_absolute():
        WORKSPACE_ROOT.mkdir(parents=True, exist_ok=True)
        p = WORKSPACE_ROOT / p

    if is_sensitive_path(p):
        raise PermissionError(f"Access denied to protected credential/system path: {p}")
    if for_write and is_bridge_self_path(p):
        raise PermissionError(f"Remote modification of MCP server directory is prohibited: {p}")
    return p


def check_terminal_command_safe(cmd: str) -> None:
    lowered = cmd.lower()
    blocked_substrings = [
        "/.ssh",
        "/.gnupg",
        "/.aws",
        "/.kube",
        "/etc/shadow",
        "/etc/gshadow",
        "public-client.json",
        "activity.jsonl",
        "rm -rf / ",
        "rm -rf /*",
        "mkfs.",
        ":(){:|:&};:",
    ]
    for bad in blocked_substrings:
        if bad in lowered:
            raise PermissionError(f"Blocked potentially unsafe or credential-exposing command pattern: {bad}")
    if str(BASE_DIR.resolve()).lower() in lowered and any(w in lowered for w in ("rm ", "mv ", "cp ", ">", "sed -i", "tee ", "chmod ", "nano ", "vim ")):
        raise PermissionError("Remote modification of MCP server files via terminal is prohibited")
    if re.search(r"\b(cat|head|tail|less|more|grep|python3?)\b.*\b(pin|origin)\b", lowered) and "bridge" in lowered:
        raise PermissionError("Blocked access to internal bridge pairing files")


def _prompt_tk_approval(scope: str, action: str, summary: str, risk: str, allow_session: bool) -> str:
    if not os.environ.get("DISPLAY"):
        return "deny"

    script = """
import json, sys, tkinter as tk
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent)) if '__file__' in globals() else None
data = json.loads(sys.argv[1])
sys.path.insert(0, data["base_dir"])
from ui_theme import PALETTE, PulseOrb, fade_in, make_animated_button

result = {"choice": "deny"}
root = tk.Tk()
root.title("AGI MCP • Approval Required")
root.attributes("-topmost", True)
root.configure(bg=PALETTE["bg"])
root.geometry("+140+120")

risk_colors = {"LOW": PALETTE["success"], "MEDIUM": PALETTE["warn"], "HIGH": "#f97316", "CRITICAL": PALETTE["danger"]}
rc = risk_colors.get(data["risk"], PALETTE["warn"])

hdr = tk.Frame(root, bg=PALETTE["bg"])
hdr.pack(fill="x", padx=16, pady=(14, 4))
PulseOrb(hdr, size=24, color=rc, bg=PALETTE["bg"]).pack(side="left", padx=(0, 8))
tk.Label(hdr, text=f"AI Action Approval • {data['risk']} RISK", fg=rc, bg=PALETTE["bg"], font=("Sans", 13, "bold")).pack(side="left")

tk.Label(root, text=f"Scope: {data['scope']}   |   Action: {data['action']}", fg=PALETTE["accent"], bg=PALETTE["bg"], font=("Monospace", 9, "bold")).pack(padx=16, pady=2, anchor="w")

box = tk.Text(root, height=6, width=64, wrap="word", bg=PALETTE["card"], fg=PALETTE["text"], font=("Monospace", 10), relief="flat", padx=10, pady=8, highlightbackground=PALETTE["border"], highlightthickness=1)
box.insert("1.0", data["summary"])
box.config(state="disabled")
box.pack(padx=16, pady=8)

bar = tk.Canvas(root, height=5, bg=PALETTE["card"], highlightthickness=0)
bar.pack(fill="x", padx=16, pady=(0, 4))
bar_rect = bar.create_rectangle(0, 0, 500, 5, fill=rc, outline="")

timer_lbl = tk.Label(root, text="Auto-denying in 60s...", fg=PALETTE["muted"], bg=PALETTE["bg"], font=("Sans", 9))
timer_lbl.pack(padx=16, anchor="w")

btn_frame = tk.Frame(root, bg=PALETTE["bg"])
btn_frame.pack(padx=16, pady=(10, 14), fill="x")

def pick(c):
    result["choice"] = c
    root.destroy()

make_animated_button(btn_frame, "Approve Once", lambda: pick("once"), bg=PALETTE["success"], hover_bg=PALETTE["success_hover"]).pack(side="left", padx=(0, 8))
if data.get("allow_session"):
    make_animated_button(btn_frame, "Approve Scope (Session)", lambda: pick("session"), bg=PALETTE["accent"], hover_bg=PALETTE["accent_hover"], fg="#08101c").pack(side="left", padx=(0, 8))
make_animated_button(btn_frame, "Deny", lambda: pick("deny"), bg=PALETTE["danger"], hover_bg=PALETTE["danger_hover"]).pack(side="right")

total_steps = 300  # 60s at 200ms
def tick(rem=total_steps):
    w = bar.winfo_width() or 500
    bar.coords(bar_rect, 0, 0, int(w * (rem / total_steps)), 5)
    if rem <= 0:
        pick("deny")
        return
    if rem % 5 == 0:
        timer_lbl.config(text=f"Auto-denying in {rem // 5}s...")
    root.after(200, tick, rem - 1)

root.after(200, tick, total_steps)
root.protocol("WM_DELETE_WINDOW", lambda: pick("deny"))
fade_in(root)
root.mainloop()
print(result["choice"])
"""
    payload = json.dumps({
        "base_dir": str(BASE_DIR),
        "scope": scope,
        "action": action,
        "summary": summary[:1200],
        "risk": risk,
        "allow_session": allow_session,
    })
    try:
        proc = sp.run(
            [sys.executable, "-c", script, payload],
            capture_output=True,
            text=True,
            timeout=65,
        )
        ans = proc.stdout.strip().splitlines()[-1] if proc.stdout.strip() else "deny"
        return ans if ans in ("once", "session", "deny") else "deny"
    except Exception:
        return "deny"


BASIC_READINGS = frozenset(("cpu","memory","battery","temperature","get_volume","get_mic","get_brightness"))

def set_basic_readings(enabled):
    perms = ensure_permissions_file()
    perms["system.monitor"]["basic_readings"] = bool(enabled)
    import tempfile
    with tempfile.NamedTemporaryFile("w",dir=PERMISSIONS_FILE.parent,delete=False) as tmp:
        json.dump(perms,tmp,indent=2)
    os.replace(tmp.name,PERMISSIONS_FILE)

def authorize(
    scope: str,
    action: str,
    summary: str,
    sensitive: bool = False,
    risk: str = "MEDIUM",
    allow_session_cache: bool = True,
) -> str:
    """Enforce 19-scope permission and local approval."""
    if is_disconnected():
        raise PermissionError("Emergency disconnect is active. Reconnect locally via ./manage.sh reconnect.")

    perms = ensure_permissions_file()
    cfg = perms.get(scope, {"enabled": False, "approval": "always"})
    if not cfg.get("enabled", False):
        raise PermissionError(f"Permission denied: scope '{scope}' is disabled.")

    if is_realtime_mode():
        return "realtime_auto"

    mode = cfg.get("approval", "auto")
    needs_prompt = (mode == "always") or (mode == "sensitive" and sensitive)
    if not needs_prompt:
        return "auto"

    if allow_session_cache and mode != "always":
        with _SESSION_LOCK:
            if scope in _SESSION_APPROVED_SCOPES:
                return "session_cached"

    choice = _prompt_tk_approval(
        scope=scope,
        action=action,
        summary=summary,
        risk=risk,
        allow_session=(allow_session_cache and mode != "always"),
    )
    if choice == "session":
        with _SESSION_LOCK:
            _SESSION_APPROVED_SCOPES.add(scope)
        return "approved_session"
    if choice == "once":
        return "approved_once"
    raise PermissionError(f"Permission denied: local user denied or timed out approval for {scope} ({action}).")


_LOG_QUEUE: "queue.Queue[str]" = __import__("queue").Queue(maxsize=2000)
_LOG_THREAD_STARTED = False


def _ensure_log_worker() -> None:
    global _LOG_THREAD_STARTED
    if _LOG_THREAD_STARTED:
        return
    with _LOG_LOCK:
        if _LOG_THREAD_STARTED:
            return
        _LOG_THREAD_STARTED = True

        def _worker() -> None:
            while True:
                line = _LOG_QUEUE.get()
                try:
                    if ACTIVITY_LOG.exists() and ACTIVITY_LOG.stat().st_size > MAX_LOG_BYTES:
                        rotated = ACTIVITY_LOG.with_suffix(".jsonl.1")
                        if rotated.exists():
                            rotated.unlink()
                        ACTIVITY_LOG.rename(rotated)
                    with ACTIVITY_LOG.open("a", encoding="utf-8") as f:
                        f.write(line)
                    ACTIVITY_LOG.chmod(0o600)
                except Exception:
                    pass

        threading.Thread(target=_worker, daemon=True, name="audit-log-writer").start()


def log_activity(
    module: str,
    action: str,
    args: dict[str, Any] | None,
    status: str,
    approval: str = "auto",
    detail: str = "",
) -> None:
    entry = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "module": module,
        "action": action,
        "args": {"fields": sorted(str(k)[:50] for k in (args or {}))[:30]},
        "status": status,
        "approval": approval,
        "detail": redact_secrets(detail[:300]),
    }
    line = json.dumps(entry, ensure_ascii=False, separators=(",", ":")) + "\n"
    _ensure_log_worker()
    try:
        _LOG_QUEUE.put_nowait(line)
    except Exception:
        pass
