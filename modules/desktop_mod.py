"""Desktop, Dynamic App Discovery, AT-SPI2 UI Understanding, Mouse, Keyboard, Clipboard, and Screen Vision/Monitoring."""

from __future__ import annotations

import base64
import tempfile
import security,tool_policy
import configparser
import io
import json
import os
import re
import shlex
import subprocess as sp
import sys
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any

from security import WORKSPACE_ROOT, authorize, redact_secrets, resolve_safe_path

# --- Screen Monitoring State ---
_MON_LOCK = threading.Lock()
_MON_ACTIVE = False
_MON_STOP_EVENT = threading.Event()
_MON_FRAMES: deque[dict[str, Any]] = deque(maxlen=10)
_MON_INDICATOR_PROC: sp.Popen | None = None
_MON_THREAD: threading.Thread | None = None


def _xdotool(*args: str, check: bool = True) -> str:
    proc = sp.run(["/usr/bin/xdotool", *args], capture_output=True, text=True, timeout=8)
    if check and proc.returncode != 0:
        raise RuntimeError(f"xdotool {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.stdout.strip()


_MONITORS_CACHE: tuple[float, list[dict[str, Any]]] = (0.0, [])


def _get_monitors() -> list[dict[str, Any]]:
    global _MONITORS_CACHE
    now = time.time()
    if now - _MONITORS_CACHE[0] < 10.0 and _MONITORS_CACHE[1]:
        return _MONITORS_CACHE[1]
    monitors = []
    res = sp.run(["xrandr", "--listmonitors"], capture_output=True, text=True, timeout=5)
    for line in res.stdout.splitlines()[1:]:
        m = re.match(r"\s*(\d+):\s+\+?(\*?)(\S+)\s+(\d+)/\d+x(\d+)/\d+\+(\d+)\+(\d+)", line)
        if m:
            monitors.append({
                "index": int(m.group(1)),
                "primary": bool(m.group(2)),
                "name": m.group(3),
                "width": int(m.group(4)),
                "height": int(m.group(5)),
                "x": int(m.group(6)),
                "y": int(m.group(7)),
            })
    _MONITORS_CACHE = (now, monitors)
    return monitors


def _grab_image(bbox: tuple[int, int, int, int] | None = None):
    """Capture screen via PIL.ImageGrab (X11) with xfce4-screenshooter fallback."""
    from PIL import Image, ImageGrab

    try:
        return ImageGrab.grab(bbox=bbox)
    except Exception:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp=Path(tmpdir)/'capture.png'
            sp.run(["xfce4-screenshooter","-f","-s",str(tmp)],check=True,timeout=8)
            with Image.open(tmp) as opened:img=opened.copy()
        if bbox:
            img = img.crop(bbox)
        return img


def _encode_image_block(img, fmt: str = "jpeg", max_dim: int = 1152) -> tuple[dict[str, Any], tuple[int, int]]:
    orig_size = img.size
    if max(img.size) > max_dim:
        img = img.copy()
        img.thumbnail((max_dim, max_dim))
    buf = io.BytesIO()
    fmt_lower = fmt.lower()
    if fmt_lower == "png":
        img.save(buf, format="PNG", optimize=True)
        mime = "image/png"
    else:
        img.convert("RGB").save(buf, format="JPEG", quality=70)
        mime = "image/jpeg"
    b64 = base64.b64encode(buf.getvalue()).decode("ascii")
    return {"type": "image", "data": b64, "mimeType": mime}, orig_size


def handle_screen_capture(args: dict[str, Any]) -> list[dict[str, Any]]:
    target = (args.get("target") or "full").lower()
    fmt = (args.get("format") or "jpeg").lower()
    authorize("screen.read", f"capture.{target}", f"Capture {target} screenshot", sensitive=False, risk="LOW")

    fast=args.get("fast",True)
    monitors = _get_monitors() if target=="monitor" or not fast else []
    active_wid = _xdotool("getactivewindow", check=False) if target=="window" or not fast else ""
    active_title = _xdotool("getwindowname", active_wid, check=False) if active_wid else ""
    bbox = None

    if target == "window":
        if active_wid:
            geom = _xdotool("getwindowgeometry", "--shell", active_wid, check=False)
            vals = {}
            for ln in geom.splitlines():
                if "=" in ln:
                    k, v = ln.split("=", 1)
                    vals[k.strip()] = int(v.strip())
            if all(k in vals for k in ("X", "Y", "WIDTH", "HEIGHT")):
                bbox = (vals["X"], vals["Y"], vals["X"] + vals["WIDTH"], vals["Y"] + vals["HEIGHT"])
    elif target == "region":
        x = int(args.get("x") or 0)
        y = int(args.get("y") or 0)
        w = int(args.get("width") or 400)
        h = int(args.get("height") or 300)
        bbox = (x, y, x + max(1, w), y + max(1, h))
    elif target == "monitor":
        idx = int(args.get("monitor_index") or 0)
        if 0 <= idx < len(monitors):
            m = monitors[idx]
            bbox = (m["x"], m["y"], m["x"] + m["width"], m["y"] + m["height"])

    if target!="full" and bbox is None:raise ValueError("Capture target unavailable")
    if bbox and (bbox[2]-bbox[0])*(bbox[3]-bbox[1])>24000000:raise ValueError("Capture region too large")
    img = _grab_image(bbox=bbox)

    saved_to = ""
    if args.get("save_to"):
        save_path = resolve_safe_path(args["save_to"], for_write=True)
        authorize("files.write","save_capture",f"Save screenshot to {save_path}",sensitive=True)
        save_path.parent.mkdir(parents=True, exist_ok=True)
        if save_path.suffix.lower() not in (".png",".jpg",".jpeg"):raise ValueError("Expected PNG or JPEG")
        with save_path.open("xb") as f:img.save(f,format="PNG" if save_path.suffix.lower()==".png" else "JPEG")
        saved_to = str(save_path)

    img_block, orig_size = _encode_image_block(img, fmt=fmt)
    meta = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "target": target,
        "resolution": f"{orig_size[0]}x{orig_size[1]}",
        "active_window": active_title,
        "monitors": monitors,
        "saved_to": saved_to,
    }
    return [{"type": "text", "text": json.dumps(meta, indent=2)}, img_block]


def _stop_monitoring_internal() -> None:
    global _MON_ACTIVE, _MON_INDICATOR_PROC
    with _MON_LOCK:
        _MON_ACTIVE = False
        _MON_FRAMES.clear()
        _MON_STOP_EVENT.set()
        if _MON_INDICATOR_PROC is not None:
            try:
                _MON_INDICATOR_PROC.terminate()
            except Exception:
                pass
            _MON_INDICATOR_PROC = None


def handle_screen_monitor(args: dict[str, Any]) -> Any:
    global _MON_ACTIVE, _MON_INDICATOR_PROC, _MON_THREAD
    action = (args.get("action") or "status").lower()

    if action == "stop":
        _stop_monitoring_internal()
        return json.dumps({"monitoring": False, "stopped": True, "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z")})

    if action == "status":
        with _MON_LOCK:
            return json.dumps({
                "monitoring": _MON_ACTIVE,
                "buffered_frames": len(_MON_FRAMES),
                "latest_timestamp": _MON_FRAMES[-1]["timestamp"] if _MON_FRAMES else None,
            })

    if action == "latest":
        authorize("screen.read", "monitor.latest", "Read latest monitored screenshot", sensitive=False, risk="LOW")
        with _MON_LOCK:
            if not _MON_FRAMES:
                return json.dumps({"monitoring": _MON_ACTIVE, "message": "No monitored frames captured yet."})
            frame = _MON_FRAMES[-1]
        return [
            {"type": "text", "text": json.dumps({"timestamp": frame["timestamp"], "active_window": frame["active_window"], "monitoring": _MON_ACTIVE})},
            frame["image"],
        ]

    if action == "start":
        interval = min(max(2.0, float(args.get("interval_sec") or 5.0)), 60.0)
        max_dur = min(max(10.0, float(args.get("max_duration_sec") or 120.0)), 600.0)
        authorize(
            "screen.monitor",
            "start",
            f"Start periodic screen monitoring (every {interval}s, max {max_dur}s) with visible STOP indicator",
            sensitive=True,
            risk="HIGH",
            allow_session_cache=False,
        )
        _stop_monitoring_internal()
        if _MON_THREAD and _MON_THREAD.is_alive():
            _MON_THREAD.join(timeout=2)
            if _MON_THREAD.is_alive():raise RuntimeError("Monitor still stopping")
        _MON_STOP_EVENT.clear()

        stop_flag = Path("/tmp/_mcp_stop_monitor.flag")
        stop_flag.unlink(missing_ok=True)

        if os.environ.get("DISPLAY"):
            base_dir = str(Path(__file__).resolve().parent.parent)
            ind_script = f"""
import pathlib, sys, tkinter as tk
sys.path.insert(0, {base_dir!r})
from ui_theme import PALETTE, PulseOrb, fade_in, make_animated_button
flag = pathlib.Path('/tmp/_mcp_stop_monitor.flag')
root = tk.Tk()
root.title('Screen Monitor')
root.attributes('-topmost', True)
root.overrideredirect(True)
root.configure(bg=PALETTE['bg'], highlightbackground=PALETTE['danger'], highlightthickness=1)
root.geometry('+18+16')
PulseOrb(root, size=20, color=PALETTE['danger'], bg=PALETTE['bg']).pack(side='left', padx=(8, 4), pady=4)
tk.Label(root, text='AI SCREEN MONITORING', fg=PALETTE['text'], bg=PALETTE['bg'], font=('Sans', 9, 'bold')).pack(side='left', padx=(0, 8), pady=4)
def stop():
    flag.write_text('stop')
    root.destroy()
make_animated_button(root, 'STOP', stop, bg=PALETTE['danger'], hover_bg=PALETTE['danger_hover'], font=('Sans', 9, 'bold'), padx=10, pady=3).pack(side='left', padx=(0, 6), pady=4)
fade_in(root)
root.mainloop()
"""
            _MON_INDICATOR_PROC = sp.Popen([sys.executable, "-c", ind_script], stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL)

        def _loop():
            global _MON_ACTIVE
            deadline = time.time() + max_dur
            while not _MON_STOP_EVENT.is_set() and time.time() < deadline:
                if security.is_disconnected() or "screen_monitor" in tool_policy.disabled() or not security.ensure_permissions_file()["screen.monitor"]["enabled"] or not _MON_INDICATOR_PROC or _MON_INDICATOR_PROC.poll() is not None:
                    break
                if stop_flag.exists():
                    stop_flag.unlink(missing_ok=True)
                    _stop_monitoring_internal()
                    break
                try:
                    img = _grab_image()
                    img_block, _ = _encode_image_block(img, fmt="jpeg", max_dim=1024)
                    wid = _xdotool("getactivewindow", check=False)
                    title = _xdotool("getwindowname", wid, check=False) if wid else ""
                    with _MON_LOCK:
                        _MON_FRAMES.append({
                            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                            "active_window": title,
                            "image": img_block,
                        })
                except Exception:
                    pass
                remaining=time.monotonic()+interval
                while time.monotonic()<remaining and not _MON_STOP_EVENT.wait(.15):
                    if stop_flag.exists() or security.is_disconnected() or time.time()>=deadline:break
            _stop_monitoring_internal()

        with _MON_LOCK:
            _MON_ACTIVE = True
        _MON_THREAD = threading.Thread(target=_loop, daemon=True, name="screen-monitor")
        _MON_THREAD.start()
        return json.dumps({"monitoring": True, "interval_sec": interval, "max_duration_sec": max_dur})

    raise ValueError(f"Unknown screen_monitor action: {action}")


# --- Dynamic Application Discovery & Window Control ---

_APPS_CACHE: tuple[float, list[dict[str, str]]] = (0.0, [])


def _scan_installed_apps() -> list[dict[str, str]]:
    global _APPS_CACHE
    now = time.time()
    if now - _APPS_CACHE[0] < 60.0 and _APPS_CACHE[1]:
        return _APPS_CACHE[1]
    dirs = [
        Path("/usr/share/applications"),
        Path("/usr/local/share/applications"),
        Path.home() / ".local/share/applications",
    ]
    apps: dict[str, dict[str, str]] = {}
    for d in dirs:
        if not d.is_dir():
            continue
        for fp in d.glob("*.desktop"):
            try:
                cp = configparser.ConfigParser(interpolation=None)
                cp.read(fp, encoding="utf-8")
                if "Desktop Entry" not in cp:
                    continue
                ent = cp["Desktop Entry"]
                if ent.get("NoDisplay", "").lower() == "true" or ent.get("Hidden", "").lower() == "true":
                    continue
                name = ent.get("Name", "").strip()
                exec_cmd = ent.get("Exec", "").strip()
                if not name or not exec_cmd:
                    continue
                clean_exec = re.sub(r"%[fFuUdDnNickvm]", "", exec_cmd).strip()
                app_id = fp.stem.lower()
                apps[app_id] = {"id": app_id, "name": name, "exec": clean_exec, "desktop_file": str(fp)}
            except Exception:
                continue

    # Ensure key CLI/desktop apps are always discoverable
    fallbacks = {
        "antigravity": ("Google Antigravity", "/usr/local/bin/antigravity"),
        "code": ("Visual Studio Code", "/usr/bin/code"),
        "chromium": ("Chromium", "/usr/bin/chromium"),
        "firefox": ("Firefox", "/usr/bin/firefox"),
        "xfce4-terminal": ("XFCE Terminal", "/usr/bin/xfce4-terminal"),
        "thunar": ("Thunar File Manager", "/usr/bin/thunar"),
        "xfce4-settings-manager": ("Settings Manager", "/usr/bin/xfce4-settings-manager"),
    }
    for k, (nm, exe) in fallbacks.items():
        if k not in apps and Path(exe).exists():
            apps[k] = {"id": k, "name": nm, "exec": exe, "desktop_file": ""}

    result = sorted(apps.values(), key=lambda x: x["name"].lower())
    _APPS_CACHE = (now, result)
    return result


def _resolve_window_id(args: dict[str, Any]) -> str:
    wid = str(args.get("window_id") or "").strip()
    if wid:
        return wid
    title = str(args.get("title") or "").strip()
    if title:
        out = _xdotool("search", "--name", title, check=False)
        lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
        if not lines:
            raise ValueError(f"No window found matching title: {title}")
        return lines[-1]
    return _xdotool("getactivewindow")


def handle_desktop_control(args: dict[str, Any]) -> str:
    action = args["action"]

    if action == "discover_apps":
        authorize("desktop.read", "discover_apps", "Discover installed desktop applications", sensitive=False, risk="LOW")
        q = (args.get("query") or "").strip().lower()
        all_apps = _scan_installed_apps()
        if q:
            all_apps = [a for a in all_apps if q in a["id"].lower() or q in a["name"].lower()]
        return json.dumps(all_apps[:80], indent=2)

    if action in ("launch_app", "open_app"):
        query = (args.get("app") or args.get("query") or "").strip().lower()
        if not query:
            raise ValueError("app name or id is required")
        app_aliases = {
            "google-chrome": "chromium",
            "chrome": "chromium",
            "browser": "chromium",
            "files": "thunar",
            "file manager": "thunar",
            "terminal": "xfce4-terminal",
            "settings": "xfce4-settings-manager",
            "editor": "mousepad",
            "vscode": "code",
            "vs code": "code",
        }
        all_apps = _scan_installed_apps()
        def _find_app(q: str):
            m = next((a for a in all_apps if a["id"] == q or a["name"].lower() == q), None)
            if not m:
                m = next((a for a in all_apps if q in a["id"].lower() or q in a["name"].lower()), None)
            return m
        match = _find_app(query) or ( _find_app(app_aliases[query]) if query in app_aliases else None )
        if not match:
            raise ValueError(f"Application not found: {query}")

        target = args.get("target")
        authorize("applications.launch", "launch_app", f"Launch {match['name']} ({match['exec']})", sensitive=True, risk="LOW")
        cmd = shlex.split(match["exec"])
        if target:
            cmd.append(str(resolve_safe_path(target)))
        WORKSPACE_ROOT.mkdir(parents=True, exist_ok=True)
        before_ids = set(_xdotool("search", "--onlyvisible", "--name", ".*", check=False).splitlines())
        proc = sp.Popen(cmd, cwd=str(WORKSPACE_ROOT), stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL, start_new_session=True)

        # Verify launch state (poll up to 3s for new window or running PID)
        new_win = ""
        for _ in range(10):
            time.sleep(0.3)
            after_ids = set(_xdotool("search", "--onlyvisible", "--name", ".*", check=False).splitlines())
            diff = after_ids - before_ids
            if diff:
                wid = sorted(diff)[-1]
                new_win = _xdotool("getwindowname", wid, check=False)
                break
        alive = proc.poll() is None
        return json.dumps({
            "launched": match["name"],
            "pid": proc.pid,
            "process_running": alive,
            "verified_window": new_win or None,
        }, indent=2)

    if action == "list_windows":
        authorize("desktop.read", "list_windows", "List open desktop windows", sensitive=False, risk="LOW")
        ids = _xdotool("search", "--onlyvisible", "--name", ".*", check=False).splitlines()
        active_wid = _xdotool("getactivewindow", check=False)
        windows = []
        for wid in ids[:60]:
            wid = wid.strip()
            if not wid:
                continue
            name = _xdotool("getwindowname", wid, check=False)
            if name:
                windows.append({"window_id": wid, "title": name, "active": wid == active_wid})
        return json.dumps(windows, indent=2)

    if action == "window_info":
        authorize("desktop.read", "window_info", "Inspect active/target window", sensitive=False, risk="LOW")
        wid = _resolve_window_id(args)
        return json.dumps({
            "window_id": wid,
            "title": _xdotool("getwindowname", wid, check=False),
            "pid": _xdotool("getwindowpid", wid, check=False),
            "geometry": _xdotool("getwindowgeometry", "--shell", wid, check=False),
        }, indent=2)

    wid = _resolve_window_id(args)
    title = _xdotool("getwindowname", wid, check=False)

    if action == "focus_window":
        authorize("applications.control", "focus_window", f"Focus window {wid} ({title})", sensitive=True, risk="LOW")
        _xdotool("windowactivate", "--sync", wid)
        active_after = _xdotool("getactivewindow", check=False)
        return json.dumps({"action": "focus_window", "window_id": wid, "title": title, "verified_active": active_after == wid})

    if action == "minimize_window":
        authorize("applications.control", "minimize_window", f"Minimize window {wid} ({title})", sensitive=True, risk="LOW")
        _xdotool("windowminimize", wid)
        return json.dumps({"action": "minimize_window", "window_id": wid, "title": title})

    if action == "maximize_window":
        authorize("applications.control", "maximize_window", f"Maximize window {wid} ({title})", sensitive=True, risk="LOW")
        _xdotool("windowactivate", "--sync", wid)
        _xdotool("key", "--window", wid, "Alt+F10")
        return json.dumps({"action": "maximize_window", "window_id": wid, "title": title})

    if action == "restore_window":
        authorize("applications.control", "restore_window", f"Restore window {wid} ({title})", sensitive=True, risk="LOW")
        _xdotool("windowactivate", "--sync", wid)
        return json.dumps({"action": "restore_window", "window_id": wid, "title": title})

    if action == "close_window":
        authorize("applications.control", "close_window", f"Close window {wid} ({title})", sensitive=True, risk="MEDIUM")
        _xdotool("windowclose", wid)
        time.sleep(0.4)
        still_exists = wid in _xdotool("search", "--name", ".*", check=False).splitlines()
        return json.dumps({"action": "close_window", "window_id": wid, "title": title, "verified_closed": not still_exists})

    raise ValueError(f"Unknown desktop action: {action}")


# --- AT-SPI2 UI Understanding & Interaction ---

def _collect_atspi_elements(node, depth: int = 0, max_depth: int = 10, out: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    if out is None:
        out = []
    if len(out) >= 120 or depth > max_depth or node is None:
        return out
    try:
        role = node.get_role_name()
        name = node.get_name() or ""
        interesting_roles = {
            "push button", "toggle button", "menu item", "check menu item", "radio button",
            "check box", "page tab", "text", "entry", "password text", "combo box",
            "dialog", "menu", "tool bar", "link", "list item", "tree item",
        }
        if role in interesting_roles and name:
            comp = node.get_component_iface()
            bbox = None
            if comp:
                rect = comp.get_extents(0)  # 0 = ATSPI_COORD_TYPE_SCREEN
                if rect.width > 0 and rect.height > 0:
                    bbox = {"x": rect.x, "y": rect.y, "w": rect.width, "h": rect.height}
            st_set = node.get_state_set()
            states = [s.value_nick for s in st_set.get_states()] if st_set else []
            if "visible" in states or bbox:
                out.append({
                    "role": role,
                    "name": name[:120],
                    "bbox": bbox,
                    "states": [s for s in states if s in ("enabled", "focused", "checked", "selected", "editable", "visible")],
                    "_node": node,
                })
        for i in range(min(node.get_child_count(), 60)):
            _collect_atspi_elements(node.get_child_at_index(i), depth + 1, max_depth, out)
    except Exception:
        pass
    return out


def _find_atspi_window(title_query: str | None = None):
    import gi
    gi.require_version("Atspi", "2.0")
    from gi.repository import Atspi

    desktop = Atspi.get_desktop(0)
    active_title = _xdotool("getactivewindow", "getwindowname", check=False)
    target = (title_query or active_title or "").lower()

    best_win = None
    for i in range(desktop.get_child_count()):
        app = desktop.get_child_at_index(i)
        if not app:
            continue
        for j in range(app.get_child_count()):
            win = app.get_child_at_index(j)
            if not win:
                continue
            wname = (win.get_name() or "").lower()
            if target and (target in wname or wname in target):
                return win, win.get_name()
            st = win.get_state_set()
            if st and any(s.value_nick == "active" for s in st.get_states()):
                best_win = win
    return best_win, (best_win.get_name() if best_win else active_title)


def handle_ui_inspect(args: dict[str, Any]) -> str:
    authorize("desktop.read", "ui_inspect", "Inspect accessible UI elements (AT-SPI2)", sensitive=False, risk="LOW")
    win, wname = _find_atspi_window(args.get("window_title"))
    if not win:
        return json.dumps({"window": wname, "elements": [], "note": "No accessible window found (try screen_capture for visual inspection)."})
    raw_elems = _collect_atspi_elements(win)
    clean = [{k: v for k, v in e.items() if k != "_node"} for e in raw_elems]
    return json.dumps({"window": wname, "element_count": len(clean), "elements": clean}, indent=2)


def handle_ui_interact(args: dict[str, Any]) -> str:
    name_q = (args.get("element_name") or "").strip().lower()
    role_q = (args.get("role") or "").strip().lower()
    if not name_q and not role_q:
        raise ValueError("element_name or role is required")

    authorize("desktop.control", "ui_interact", f"Interact with UI element name='{name_q}' role='{role_q}'", sensitive=True, risk="MEDIUM")
    win, wname = _find_atspi_window(args.get("window_title"))
    if not win:
        raise RuntimeError("Target accessible window not found")

    elems = _collect_atspi_elements(win)
    match = None
    for e in elems:
        if name_q and name_q not in e["name"].lower():
            continue
        if role_q and role_q != e["role"].lower():
            continue
        match = e
        break
    if not match:
        raise ValueError(f"UI element not found in '{wname}' (name='{name_q}', role='{role_q}')")

    # Prefer AT-SPI action interface, fallback to bounding-box click
    acted = False
    try:
        act = match["_node"].get_action_iface()
        if act and act.get_n_actions() > 0:
            acted = bool(act.do_action(0))
    except Exception:
        acted = False

    if not acted and match["bbox"]:
        cx = match["bbox"]["x"] + match["bbox"]["w"] // 2
        cy = match["bbox"]["y"] + match["bbox"]["h"] // 2
        _xdotool("mousemove", str(cx), str(cy), "click", "1")
        acted = True

    return json.dumps({
        "window": wname,
        "element": {"role": match["role"], "name": match["name"], "bbox": match["bbox"]},
        "interacted": acted,
    }, indent=2)


# --- Mouse, Keyboard & Clipboard ---

def handle_mouse_control(args: dict[str, Any]) -> str:
    action = args["action"]
    if action == "position":
        authorize("mouse.control", "position", "Read current mouse cursor position", sensitive=False, risk="LOW")
        return _xdotool("getmouselocation")

    x = args.get("x")
    y = args.get("y")
    authorize("mouse.control", action, f"Mouse {action} (x={x}, y={y})", sensitive=True, risk="MEDIUM")

    if action == "move":
        if x is None or y is None:
            raise ValueError("x and y are required for move")
        _xdotool("mousemove", str(int(x)), str(int(y)))
        return json.dumps({"action": "move", "location": _xdotool("getmouselocation")})

    if action in ("click", "double_click", "right_click"):
        if x is not None and y is not None:
            _xdotool("mousemove", str(int(x)), str(int(y)))
        btn = "3" if action == "right_click" else str(int(args.get("button") or 1))
        if action == "double_click":
            _xdotool("click", "--repeat", "2", "--delay", "80", btn)
        else:
            _xdotool("click", btn)
        return json.dumps({"action": action, "button": btn, "location": _xdotool("getmouselocation")})

    if action == "scroll":
        direction = (args.get("direction") or "down").lower()
        clicks = min(max(1, int(args.get("clicks") or 3)), 30)
        btn = {"up": "4", "down": "5", "left": "6", "right": "7"}.get(direction)
        if not btn:
            raise ValueError("direction must be up, down, left, or right")
        if x is not None and y is not None:
            _xdotool("mousemove", str(int(x)), str(int(y)))
        _xdotool("click", "--repeat", str(clicks), "--delay", "40", btn)
        return json.dumps({"action": "scroll", "direction": direction, "clicks": clicks})

    if action == "drag_drop":
        x2, y2 = args.get("x2"), args.get("y2")
        if None in (x, y, x2, y2):
            raise ValueError("x, y, x2, y2 are required for drag_drop")
        btn = str(int(args.get("button") or 1))
        _xdotool("mousemove", str(int(x)), str(int(y)), "mousedown", btn, "mousemove", "--sync", str(int(x2)), str(int(y2)), "mouseup", btn)
        return json.dumps({"action": "drag_drop", "from": [int(x), int(y)], "to": [int(x2), int(y2)]})

    raise ValueError(f"Unknown mouse action: {action}")


def _clipboard_get() -> str:
    import gi
    gi.require_version("Gtk", "3.0")
    gi.require_version("Gdk", "3.0")
    from gi.repository import Gdk, Gtk
    cb = Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD)
    return cb.wait_for_text() or ""


def _clipboard_set(text: str) -> None:
    import gi
    gi.require_version("Gtk", "3.0")
    gi.require_version("Gdk", "3.0")
    from gi.repository import Gdk, Gtk
    cb = Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD)
    cb.set_text(text, -1)
    cb.store()
    while Gtk.events_pending():
        Gtk.main_iteration()


def handle_clipboard_manage(args: dict[str, Any]) -> str:
    action = args["action"]
    if action == "get":
        authorize("clipboard.access", "get", "Read system clipboard", sensitive=True, risk="MEDIUM")
        return redact_secrets(_clipboard_get()[:32000])
    if action == "set":
        text = args.get("text") or ""
        authorize("clipboard.access", "set", f"Set clipboard ({len(text)} chars)", sensitive=True, risk="MEDIUM")
        _clipboard_set(text)
        return json.dumps({"clipboard_set": True, "length": len(text)})
    if action == "clear":
        authorize("clipboard.access", "clear", "Clear system clipboard", sensitive=True, risk="LOW")
        _clipboard_set("")
        return json.dumps({"clipboard_cleared": True})
    raise ValueError(f"Unknown clipboard action: {action}")


def handle_keyboard_control(args: dict[str, Any]) -> str:
    action = args["action"]

    # Verify target window before sending input
    if args.get("window_title"):
        wid = _resolve_window_id({"title": args["window_title"]})
        _xdotool("windowactivate", "--sync", wid)
    else:
        wid = _xdotool("getactivewindow", check=False)
    win_title = _xdotool("getwindowname", wid, check=False) if wid else ""

    if action == "type":
        text = args.get("text") or ""
        if not text:
            raise ValueError("text is required")
        preview = text[:80] + ("..." if len(text) > 80 else "")
        authorize("keyboard.control", "type", f"Type into '{win_title}': {preview!r}", sensitive=True, risk="MEDIUM")

        is_ascii_simple = text.isascii() and "\n" not in text and "\r" not in text and len(text) <= 80
        if is_ascii_simple:
            _xdotool("type", "--clearmodifiers", "--delay", "2", "--", text)
            method = "xdotool_type"
        else:
            # Reliable multiline / Unicode / source-code entry via clipboard paste
            _clipboard_set(text)
            time.sleep(0.03)
            is_term = any(t in win_title.lower() for t in ("terminal", "konsole", "xterm", "alacritty", "kitty"))
            _xdotool("key", "--clearmodifiers", "ctrl+shift+v" if is_term else "ctrl+v")
            method = "clipboard_paste"

        return json.dumps({"typed_chars": len(text), "method": method, "target_window": win_title})

    if action in ("key", "shortcut"):
        keys = (args.get("keys") or "").strip()
        if not keys:
            raise ValueError("keys is required (e.g. 'Return', 'ctrl+c', 'alt+Tab')")
        authorize("keyboard.control", action, f"Press {keys} in '{win_title}'", sensitive=True, risk="MEDIUM")
        _xdotool("key", "--clearmodifiers", *keys.split())
        return json.dumps({"pressed": keys, "target_window": win_title})

    raise ValueError(f"Unknown keyboard action: {action}")


# --- Screen Recording (Animated WebP + Key-Frame Vision) ---

_REC_LOCK = threading.Lock()
_REC_ACTIVE = False
_REC_STOP_EVENT = threading.Event()
_REC_FRAMES: list[Any] = []
_REC_META: dict[str, Any] = {}
_REC_THREAD: threading.Thread | None = None


def _save_recording_and_summarize() -> list[dict[str, Any]]:
    rec_dir = WORKSPACE_ROOT / "recordings"
    rec_dir.mkdir(parents=True, exist_ok=True)
    with _REC_LOCK:
        frames = list(_REC_FRAMES)
        meta = dict(_REC_META)
        _REC_FRAMES.clear()

    if not frames:
        return [{"type": "text", "text": json.dumps({"recorded": False, "message": "No frames captured."})}]

    fps = float(meta.get("fps") or 5.0)
    duration_ms = max(50, int(1000 / fps))
    fname = meta.get("filename") or f"rec_{time.strftime('%Y%m%d_%H%M%S')}.webp"
    if not fname.endswith((".webp", ".gif")):
        fname += ".webp"
    out_path = resolve_safe_path(str(rec_dir / Path(fname).name), for_write=True)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    fmt = "GIF" if out_path.suffix.lower() == ".gif" else "WEBP"
    frames[0].save(
        str(out_path),
        format=fmt,
        save_all=True,
        append_images=frames[1:],
        duration=duration_ms,
        loop=0,
        quality=65,
    )

    # Pick up to 3 representative frames (start, middle, end) so AI can see what happened
    idxs = sorted({0, len(frames) // 2, len(frames) - 1})
    content: list[dict[str, Any]] = [
        {
            "type": "text",
            "text": json.dumps({
                "recorded": True,
                "file_path": str(out_path),
                "format": fmt.lower(),
                "frames": len(frames),
                "fps": fps,
                "duration_sec": round(len(frames) / fps, 2),
                "size_bytes": out_path.stat().st_size,
                "preview_frames": len(idxs),
            }, indent=2),
        }
    ]
    for i in idxs:
        blk, _ = _encode_image_block(frames[i], fmt="jpeg", max_dim=960)
        content.append(blk)
    return content


def handle_screen_record(args: dict[str, Any]) -> Any:
    global _REC_ACTIVE, _REC_THREAD
    action = (args.get("action") or "status").lower()

    if action == "status":
        with _REC_LOCK:
            return json.dumps({
                "recording": _REC_ACTIVE,
                "frames_captured": len(_REC_FRAMES),
                "fps": _REC_META.get("fps"),
                "started_at": _REC_META.get("started_at"),
            })

    if action == "list":
        rec_dir = WORKSPACE_ROOT / "recordings"
        if not rec_dir.is_dir():
            return "[]"
        files = [
            {"name": p.name, "path": str(p), "size_bytes": p.stat().st_size}
            for p in sorted(rec_dir.iterdir(), key=lambda x: x.stat().st_mtime, reverse=True)[:30]
            if p.is_file()
        ]
        return json.dumps(files, indent=2)

    if action == "stop":
        _REC_STOP_EVENT.set()
        if _REC_THREAD is not None and _REC_THREAD.is_alive():
            _REC_THREAD.join(timeout=5.0)
        with _REC_LOCK:
            _REC_ACTIVE = False
        return _save_recording_and_summarize()

    if action in ("start", "record_clip"):
        fps = min(max(1.0, float(args.get("fps") or 5.0)), 10.0)
        max_dur = min(max(1.0, float(args.get("duration_sec") or args.get("max_duration_sec") or (5.0 if action == "record_clip" else 30.0))), 60.0)
        authorize("screen.read", f"screen_record.{action}", f"Record screen ({fps} fps, {max_dur}s)", sensitive=False, risk="LOW")

        _REC_STOP_EVENT.set()
        if _REC_THREAD is not None and _REC_THREAD.is_alive():
            _REC_THREAD.join(timeout=3.0)
        _REC_STOP_EVENT.clear()

        with _REC_LOCK:
            _REC_FRAMES.clear()
            _REC_META.clear()
            _REC_META.update({
                "fps": fps,
                "max_duration_sec": max_dur,
                "filename": args.get("filename"),
                "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            })
            _REC_ACTIVE = True

        def _rec_loop() -> None:
            global _REC_ACTIVE
            interval = 1.0 / fps
            deadline = time.time() + max_dur
            max_frames = int(fps * max_dur) + 1
            while not _REC_STOP_EVENT.is_set() and time.time() < deadline:
                t0 = time.perf_counter()
                try:
                    img = _grab_image()
                    if max(img.size) > 960:
                        img = img.copy()
                        img.thumbnail((960, 960))
                    with _REC_LOCK:
                        if len(_REC_FRAMES) < max_frames:
                            _REC_FRAMES.append(img.convert("RGB"))
                except Exception:
                    pass
                wait = max(0.01, interval - (time.perf_counter() - t0))
                _REC_STOP_EVENT.wait(wait)
            with _REC_LOCK:
                _REC_ACTIVE = False

        _REC_THREAD = threading.Thread(target=_rec_loop, daemon=True, name="screen-recorder")
        _REC_THREAD.start()

        if action == "record_clip":
            _REC_THREAD.join(timeout=max_dur + 3.0)
            return _save_recording_and_summarize()

        return json.dumps({"recording": True, "fps": fps, "max_duration_sec": max_dur})

    raise ValueError(f"Unknown screen_record action: {action}")
