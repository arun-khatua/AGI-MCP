"""System Monitoring, Process, Network, Software, Settings (Audio/Mic/Display/Brightness), and Power Management."""

from __future__ import annotations

import json
import os
import platform
import re
import signal
import socket
import subprocess as sp
import time
from pathlib import Path
from typing import Any

import psutil

from security import WORKSPACE_ROOT, authorize, redact_secrets

PROTECTED_PROCESS_NAMES = {"systemd", "init", "cloudflared", "dbus-daemon", "Xorg", "lightdm", "xfce4-session"}


def handle_system_monitor(args: dict[str, Any]) -> str:
    from concurrent.futures import ThreadPoolExecutor

    metric = (args.get("metric") or "all").lower()
    authorize("system.monitor", metric, f"Read system metric: {metric}", sensitive=False, risk="LOW")

    data: dict[str, Any] = {}

    if metric in ("all", "os"):
        u = platform.uname()
        boot = psutil.boot_time()
        up_secs = int(time.time() - boot)
        data["os"] = {
            "system": u.system,
            "node": u.node,
            "release": u.release,
            "machine": u.machine,
            "uptime_seconds": up_secs,
            "uptime_human": f"{up_secs // 3600}h {(up_secs % 3600) // 60}m",
        }

    if metric in ("all", "cpu"):
        freq = psutil.cpu_freq()
        per_core = psutil.cpu_percent(interval=0.05, percpu=True)
        data["cpu"] = {
            "percent_total": round(sum(per_core) / max(1, len(per_core)), 1),
            "per_core": per_core,
            "cores_logical": psutil.cpu_count(logical=True),
            "cores_physical": psutil.cpu_count(logical=False),
            "freq_mhz": round(freq.current, 1) if freq else None,
            "load_avg": os.getloadavg(),
        }

    if metric in ("all", "memory"):
        vm = psutil.virtual_memory()
        sm = psutil.swap_memory()
        data["memory"] = {
            "ram_percent": vm.percent,
            "ram_used_gb": round(vm.used / (1024**3), 2),
            "ram_total_gb": round(vm.total / (1024**3), 2),
            "swap_percent": sm.percent,
            "swap_used_gb": round(sm.used / (1024**3), 2),
        }

    if metric in ("all", "disk"):
        parts = []
        for p in psutil.disk_partitions(all=False):
            if p.fstype in ("squashfs", "tmpfs", "devtmpfs"):
                continue
            try:
                u = psutil.disk_usage(p.mountpoint)
                parts.append({
                    "mount": p.mountpoint,
                    "device": p.device,
                    "percent": u.percent,
                    "used_gb": round(u.used / (1024**3), 2),
                    "total_gb": round(u.total / (1024**3), 2),
                })
            except Exception:
                pass
        data["disk"] = parts

    if metric in ("all", "battery"):
        bat = psutil.sensors_battery()
        data["battery"] = (
            {"percent": round(bat.percent, 1), "plugged_in": bat.power_plugged, "secs_left": bat.secsleft}
            if bat else "No battery detected"
        )

    if metric in ("all", "temperature"):
        temps = {}
        try:
            for chip, entries in psutil.sensors_temperatures().items():
                temps[chip] = [{"label": e.label or chip, "current_c": e.current, "high_c": e.high} for e in entries]
        except Exception:
            pass
        data["temperature"] = temps or "No thermal sensors reported"

    def _run_cmd_lines(cmd: list[str]) -> list[str]:
        try:
            r = sp.run(cmd, capture_output=True, text=True, timeout=2)
            return [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]
        except Exception:
            return []

    with ThreadPoolExecutor(max_workers=3) as pool:
        f_gpu = pool.submit(_run_cmd_lines, ["lspci"]) if metric in ("all", "gpu") else None
        f_usb = pool.submit(_run_cmd_lines, ["lsusb"]) if metric in ("all", "peripherals") else None
        f_net = pool.submit(_run_cmd_lines, ["nmcli", "-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "dev"]) if metric in ("all", "network") else None

        if f_gpu:
            gpu_lines = [ln for ln in f_gpu.result() if any(k in ln for k in ("VGA", "3D", "Display"))]
            data["gpu"] = gpu_lines or ["No GPU info available"]
        if f_usb:
            data["peripherals"] = f_usb.result()[:30]
        if f_net:
            data["network"] = f_net.result()

    return json.dumps(data, separators=(",", ":"))


def handle_process_manage(args: dict[str, Any]) -> str:
    action = args["action"]

    if action in ("list", "search"):
        authorize("system.monitor", f"process.{action}", f"Process {action}", sensitive=False, risk="LOW")
        q = (args.get("query") or "").lower()
        sort_by = args.get("sort_by") or "cpu"
        procs = []
        for p in psutil.process_iter(["pid", "name", "username", "cpu_percent", "memory_percent", "status"]):
            try:
                info = p.info
                if q and q not in (info.get("name") or "").lower():
                    continue
                procs.append(info)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        key = "memory_percent" if sort_by == "memory" else "cpu_percent"
        procs.sort(key=lambda x: x.get(key) or 0.0, reverse=True)
        return json.dumps(procs[:40], indent=2)

    if action == "info":
        pid = int(args["pid"])
        authorize("system.monitor", "process.info", f"Inspect process PID {pid}", sensitive=False, risk="LOW")
        p = psutil.Process(pid)
        return json.dumps({
            "pid": p.pid,
            "name": p.name(),
            "status": p.status(),
            "cmdline": redact_secrets(" ".join(p.cmdline())[:500]),
            "cpu_percent": p.cpu_percent(interval=0.1),
            "memory_mb": round(p.memory_info().rss / (1024**2), 2),
        }, indent=2)

    if action == "start":
        cmd = args.get("command") or ""
        if not cmd.strip():
            raise ValueError("command is required")
        authorize("system.settings", "process.start", f"Start background process: {cmd}", sensitive=True, risk="HIGH", allow_session_cache=False)
        WORKSPACE_ROOT.mkdir(parents=True, exist_ok=True)
        proc = sp.Popen(
            ["/bin/bash", "-lc", cmd],
            cwd=str(WORKSPACE_ROOT),
            stdin=sp.DEVNULL,
            stdout=sp.DEVNULL,
            stderr=sp.DEVNULL,
            start_new_session=True,
        )
        return json.dumps({"started": True, "pid": proc.pid})

    if action in ("stop", "kill"):
        pid = int(args["pid"])
        if pid <= 1 or pid == os.getpid():
            raise PermissionError(f"Refusing to terminate protected PID {pid}")
        p = psutil.Process(pid)
        pname = p.name()
        if pname in PROTECTED_PROCESS_NAMES or "bridge.py" in " ".join(p.cmdline()):
            raise PermissionError(f"Refusing to terminate protected process: {pname} ({pid})")
        authorize("system.settings", f"process.{action}", f"{action.upper()} process {pname} (PID {pid})", sensitive=True, risk="HIGH", allow_session_cache=False)
        os.kill(pid, signal.SIGKILL if action == "kill" else signal.SIGTERM)
        return json.dumps({"signal": "SIGKILL" if action == "kill" else "SIGTERM", "pid": pid, "name": pname})

    raise ValueError(f"Unknown process action: {action}")


def handle_network_manage(args: dict[str, Any]) -> str:
    action = args["action"]

    if action == "status":
        authorize("system.monitor", "network.status", "Check network status", sensitive=False, risk="LOW")
        nm = sp.run(["nmcli", "-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "dev"], capture_output=True, text=True, timeout=5)
        return nm.stdout.strip() or nm.stderr.strip()

    if action == "wifi_list":
        authorize("system.monitor", "network.wifi_list", "Scan nearby Wi-Fi networks", sensitive=False, risk="LOW")
        nm = sp.run(["nmcli", "-f", "IN-USE,SSID,SIGNAL,SECURITY", "dev", "wifi", "list"], capture_output=True, text=True, timeout=10)
        return nm.stdout.strip() or nm.stderr.strip()

    if action == "wifi_connect":
        ssid = (args.get("ssid") or "").strip()
        if not ssid:
            raise ValueError("ssid is required")
        authorize("system.settings", "network.wifi_connect", f"Connect to Wi-Fi SSID: {ssid}", sensitive=True, risk="HIGH", allow_session_cache=False)
        cmd = ["nmcli", "dev", "wifi", "connect", ssid]
        if args.get("password"):
            cmd.extend(["password", str(args["password"])])
        res = sp.run(cmd, capture_output=True, text=True, timeout=20)
        return redact_secrets((res.stdout + "\n" + res.stderr).strip())

    if action == "wifi_disconnect":
        iface = (args.get("interface") or "wlan0").strip()
        authorize("system.settings", "network.wifi_disconnect", f"Disconnect Wi-Fi interface {iface}", sensitive=True, risk="HIGH", allow_session_cache=False)
        res = sp.run(["nmcli", "dev", "disconnect", iface], capture_output=True, text=True, timeout=10)
        return (res.stdout + "\n" + res.stderr).strip()

    if action == "bluetooth_status":
        authorize("system.monitor", "network.bluetooth_status", "Check Bluetooth status", sensitive=False, risk="LOW")
        res = sp.run(["bluetoothctl", "show"], capture_output=True, text=True, timeout=5)
        devs = sp.run(["bluetoothctl", "devices"], capture_output=True, text=True, timeout=5)
        return (res.stdout + "\n--- Devices ---\n" + devs.stdout).strip()

    if action == "bluetooth_scan":
        authorize("system.monitor", "network.bluetooth_scan", "Scan Bluetooth devices", sensitive=False, risk="LOW")
        res = sp.run(["bluetoothctl", "--timeout", "5", "scan", "on"], capture_output=True, text=True, timeout=10)
        return res.stdout.strip()

    if action in ("bluetooth_connect", "bluetooth_disconnect"):
        mac = (args.get("mac") or "").strip()
        if not re.fullmatch(r"([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", mac):
            raise ValueError("Valid Bluetooth MAC address (XX:XX:XX:XX:XX:XX) is required")
        sub = "connect" if action == "bluetooth_connect" else "disconnect"
        authorize("system.settings", f"network.{action}", f"Bluetooth {sub} {mac}", sensitive=True, risk="MEDIUM")
        res = sp.run(["bluetoothctl", sub, mac], capture_output=True, text=True, timeout=15)
        return (res.stdout + "\n" + res.stderr).strip()

    if action == "ping":
        host = (args.get("host") or "").strip()
        if not re.fullmatch(r"[A-Za-z0-9.\-:]+", host):
            raise ValueError("Invalid host")
        authorize("system.monitor", "network.ping", f"Ping {host}", sensitive=False, risk="LOW")
        res = sp.run(["ping", "-c", "4", "-W", "2", host], capture_output=True, text=True, timeout=12)
        return (res.stdout + "\n" + res.stderr).strip()

    if action == "dns_lookup":
        host = (args.get("host") or "").strip()
        authorize("system.monitor", "network.dns_lookup", f"DNS lookup for {host}", sensitive=False, risk="LOW")
        return json.dumps(socket.getaddrinfo(host, None), default=str, indent=2)[:4000]

    if action == "ports":
        authorize("system.monitor", "network.ports", "List listening network ports", sensitive=False, risk="LOW")
        conns = []
        for c in psutil.net_connections(kind="inet"):
            if c.status == "LISTEN":
                conns.append({"addr": f"{c.laddr.ip}:{c.laddr.port}", "pid": c.pid})
        return json.dumps(conns[:60], indent=2)

    raise ValueError(f"Unknown network action: {action}")


def handle_software_manage(args: dict[str, Any]) -> str:
    action = args["action"]
    manager = (args.get("manager") or "apt").lower()
    pkg = (args.get("package") or "").strip()

    if manager not in ("apt", "snap", "pip"):
        raise ValueError("manager must be apt, snap, or pip")

    if action in ("list_installed", "search", "info"):
        authorize("system.monitor", f"software.{manager}.{action}", f"Software {action} ({manager} {pkg})", sensitive=False, risk="LOW")
        if manager == "apt":
            if action == "list_installed":
                cmd = ["dpkg-query", "-W", "-f=${Package}\t${Version}\n"]
            elif action == "search":
                cmd = ["apt-cache", "search", pkg]
            else:
                cmd = ["apt-cache", "show", pkg]
        elif manager == "snap":
            cmd = ["snap", "list"] if action == "list_installed" else ["snap", "find" if action == "search" else "info", pkg]
        else:
            cmd = ["python3", "-m", "pip", "list" if action == "list_installed" else "show", *([pkg] if action != "list_installed" else [])]
        res = sp.run(cmd, capture_output=True, text=True, timeout=20)
        return (res.stdout + "\n" + res.stderr).strip()[:12000]

    if action in ("install", "update", "uninstall"):
        if action != "update" and not re.fullmatch(r"[A-Za-z0-9.+_\-]+", pkg):
            raise ValueError("Valid package name is required")
        authorize(
            "software.manage",
            f"{manager}.{action}",
            f"{action.upper()} package via {manager}: {pkg or '(all)'}",
            sensitive=True,
            risk="CRITICAL",
            allow_session_cache=False,
        )
        if manager == "pip":
            if action == "install":
                cmd = ["python3", "-m", "pip", "install", pkg]
            elif action == "uninstall":
                cmd = ["python3", "-m", "pip", "uninstall", "-y", pkg]
            else:
                cmd = ["python3", "-m", "pip", "install", "--upgrade", pkg]
        elif manager == "snap":
            sub = "install" if action == "install" else ("remove" if action == "uninstall" else "refresh")
            cmd = ["pkexec", "snap", sub, *([pkg] if pkg else [])]
        else:
            if action == "update":
                cmd = ["pkexec", "apt-get", "update"]
            elif action == "install":
                cmd = ["pkexec", "apt-get", "install", "-y", pkg]
            else:
                cmd = ["pkexec", "apt-get", "remove", "-y", pkg]
        res = sp.run(cmd, capture_output=True, text=True, timeout=120)
        return (res.stdout + "\n" + res.stderr).strip()[:12000]

    raise ValueError(f"Unknown software action: {action}")


def _primary_xrandr_output() -> str:
    res = sp.run(["xrandr", "--query"], capture_output=True, text=True, timeout=5)
    for line in res.stdout.splitlines():
        if " connected" in line:
            return line.split()[0]
    return "eDP-1"


def handle_system_settings(args: dict[str, Any]) -> str:
    action = args["action"]

    if action == "get_volume":
        authorize("system.monitor", "get_volume", "Read speaker volume", sensitive=False, risk="LOW")
        res = sp.run(["pactl", "get-sink-volume", "@DEFAULT_SINK@"], capture_output=True, text=True, timeout=5)
        mute = sp.run(["pactl", "get-sink-mute", "@DEFAULT_SINK@"], capture_output=True, text=True, timeout=5)
        return (res.stdout.strip() + "\n" + mute.stdout.strip()).strip()

    if action == "set_volume":
        level = min(max(0, int(args["value"])), 150)
        authorize("system.settings", "set_volume", f"Set speaker volume to {level}%", sensitive=True, risk="LOW")
        sp.run(["pactl", "set-sink-volume", "@DEFAULT_SINK@", f"{level}%"], check=True, timeout=5)
        return json.dumps({"volume_percent": level})

    if action == "mute":
        state = str(args.get("value", "toggle")).lower()
        val = "1" if state in ("true", "1", "yes", "on") else ("0" if state in ("false", "0", "no", "off") else "toggle")
        authorize("system.settings", "mute", f"Set speaker mute: {val}", sensitive=True, risk="LOW")
        sp.run(["pactl", "set-sink-mute", "@DEFAULT_SINK@", val], check=True, timeout=5)
        return json.dumps({"mute": val})

    if action == "get_mic":
        authorize("system.monitor", "get_mic", "Read microphone volume", sensitive=False, risk="LOW")
        res = sp.run(["pactl", "get-source-volume", "@DEFAULT_SOURCE@"], capture_output=True, text=True, timeout=5)
        mute = sp.run(["pactl", "get-source-mute", "@DEFAULT_SOURCE@"], capture_output=True, text=True, timeout=5)
        return (res.stdout.strip() + "\n" + mute.stdout.strip()).strip()

    if action == "set_mic":
        level = min(max(0, int(args["value"])), 150)
        authorize("system.settings", "set_mic", f"Set microphone volume to {level}%", sensitive=True, risk="LOW")
        sp.run(["pactl", "set-source-volume", "@DEFAULT_SOURCE@", f"{level}%"], check=True, timeout=5)
        return json.dumps({"mic_volume_percent": level})

    if action == "mute_mic":
        state = str(args.get("value", "toggle")).lower()
        val = "1" if state in ("true", "1", "yes", "on") else ("0" if state in ("false", "0", "no", "off") else "toggle")
        authorize("system.settings", "mute_mic", f"Set microphone mute: {val}", sensitive=True, risk="LOW")
        sp.run(["pactl", "set-source-mute", "@DEFAULT_SOURCE@", val], check=True, timeout=5)
        return json.dumps({"mic_mute": val})

    if action == "get_brightness":
        authorize("system.monitor", "get_brightness", "Read screen brightness", sensitive=False, risk="LOW")
        bl_dirs = list(Path("/sys/class/backlight").glob("*"))
        if bl_dirs:
            d = bl_dirs[0]
            cur = int((d / "brightness").read_text().strip())
            mx = int((d / "max_brightness").read_text().strip())
            return json.dumps({"device": d.name, "percent": round(cur * 100 / mx, 1), "raw": cur, "max": mx})
        return "Backlight sysfs not found"

    if action == "set_brightness":
        pct = min(max(10, int(args["value"])), 100)
        authorize("system.settings", "set_brightness", f"Set screen brightness to {pct}%", sensitive=True, risk="LOW")
        out_name = _primary_xrandr_output()
        sp.run(["xrandr", "--output", out_name, "--brightness", f"{pct / 100:.2f}"], check=True, timeout=5)
        return json.dumps({"output": out_name, "brightness_percent": pct})

    if action == "display_info":
        authorize("system.monitor", "display_info", "Read display configuration", sensitive=False, risk="LOW")
        res = sp.run(["xrandr", "--query"], capture_output=True, text=True, timeout=5)
        return res.stdout[:6000]

    if action == "notify":
        title = str(args.get("title") or "Arun Laptop AI")
        body = str(args.get("value") or "")
        authorize("system.settings", "notify", f"Show desktop notification: {title}", sensitive=False, risk="LOW")
        sp.run(["notify-send", title, body], check=True, timeout=5)
        return json.dumps({"notified": True, "title": title})

    raise ValueError(f"Unknown settings action: {action}")


def handle_power_manage(args: dict[str, Any]) -> str:
    action = args["action"]
    if action not in ("lock", "sleep", "restart", "shutdown"):
        raise ValueError("action must be lock, sleep, restart, or shutdown")

    authorize(
        "power.manage",
        action,
        f"POWER ACTION: {action.upper()} laptop now!",
        sensitive=True,
        risk="CRITICAL",
        allow_session_cache=False,
    )

    if action == "lock":
        sp.Popen(["loginctl", "lock-session"], start_new_session=True)
        return json.dumps({"power_action": "lock", "requested": True})
    if action == "sleep":
        sp.Popen(["systemctl", "suspend"], start_new_session=True)
        return json.dumps({"power_action": "sleep", "requested": True})
    if action == "restart":
        sp.Popen(["systemctl", "reboot"], start_new_session=True)
        return json.dumps({"power_action": "restart", "requested": True})
    if action == "shutdown":
        sp.Popen(["systemctl", "poweroff"], start_new_session=True)
        return json.dumps({"power_action": "shutdown", "requested": True})
    raise ValueError(action)
