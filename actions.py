"""MCP 3.0 Tool definitions and unified dispatcher for Arun Laptop."""

from __future__ import annotations

import json
import re
from typing import Any

from modules.browser_mod import handle_browser_control
from modules.desktop_mod import (
    handle_clipboard_manage,
    handle_desktop_control,
    handle_keyboard_control,
    handle_mouse_control,
    handle_screen_capture,
    handle_screen_monitor,
    handle_screen_record,
    handle_ui_inspect,
    handle_ui_interact,
)
from modules.exec_mod import handle_code_run, handle_git_manage, handle_terminal_run
from modules.files_mod import (
    handle_backup_manage,
    handle_document_manage,
    handle_file_manage,
    handle_folder_manage,
)
from modules.system_mod import (
    handle_network_manage,
    handle_power_manage,
    handle_process_manage,
    handle_software_manage,
    handle_system_monitor,
    handle_system_settings,
)
from security import WORKSPACE_ROOT, log_activity, authorize, is_disconnected
import portable,live_output,tool_policy


def _tool(
    name: str,
    desc: str,
    props: dict[str, Any],
    required: list[str] | None = None,
    read_only: bool = False,
    destructive: bool = False,
    open_world: bool = False,
) -> dict[str, Any]:
    return {
        "name": name,
        "description": desc,
        "inputSchema": {
            "type": "object",
            "properties": props,
            "required": required or [],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": read_only,
            "destructiveHint": destructive,
            "openWorldHint": open_world,
        },
    }


TOOLS: list[dict[str, Any]] = [
    # --- Legacy compatible tools ---
    _tool("list_files", "List files in ChatWorkspace", {}, read_only=True),
    _tool("read_file", "Read one file in ChatWorkspace", {"name": {"type": "string"}}, ["name"], read_only=True),
    _tool("create_file", "Create a new file in ChatWorkspace without overwrite", {"name": {"type": "string"}, "text": {"type": "string"}}, ["name", "text"]),
    _tool("edit_file", "Replace exact text in an existing ChatWorkspace file (creates backup)", {"name": {"type": "string"}, "old": {"type": "string"}, "new": {"type": "string"}}, ["name", "old", "new"]),
    _tool("system_status", "Read current CPU, RAM, disk, OS, battery, and hardware status", {}, read_only=True),
    _tool("open_app", "Launch any installed desktop application by name or ID (e.g. antigravity, code, chromium, firefox, terminal, files)", {"app": {"type": "string"}}, ["app"], open_world=True),
    _tool("test_python", "Run one Python file from ChatWorkspace in an isolated no-network sandbox", {"name": {"type": "string"}}, ["name"]),

    # --- Vision & Monitoring ---
    _tool(
        "screen_capture",
        "Capture a real screenshot (full, window, region, or monitor) and return actual MCP image content + active window & monitor metadata.",
        {
            "fast":{"type":"boolean","default":True,"description":"Skip extra desktop metadata for lower latency."},
            "target": {"type": "string", "enum": ["full", "window", "region", "monitor"]},
            "format": {"type": "string", "enum": ["jpeg", "png"]},
            "monitor_index": {"type": "integer"},
            "x": {"type": "integer"},
            "y": {"type": "integer"},
            "width": {"type": "integer"},
            "height": {"type": "integer"},
            "save_to": {"type": "string"},
        },
        [],
        read_only=True,
    ),
    _tool(
        "screen_monitor",
        "User-authorized periodic screen monitoring with visible STOP indicator: start, latest (returns image), status, stop.",
        {
            "action": {"type": "string", "enum": ["start", "latest", "status", "stop"]},
            "interval_sec": {"type": "number"},
            "max_duration_sec": {"type": "number"},
        },
        ["action"],
    ),
    _tool(
        "screen_record",
        "Record laptop screen video (animated WebP/GIF) and return file path plus key-frame preview images for AI vision: start, stop, status, list, record_clip.",
        {
            "action": {"type": "string", "enum": ["start", "stop", "status", "list", "record_clip"]},
            "fps": {"type": "number"},
            "duration_sec": {"type": "number"},
            "max_duration_sec": {"type": "number"},
            "filename": {"type": "string"},
        },
        ["action"],
    ),

    # --- Desktop, Apps & AT-SPI2 UI ---
    _tool(
        "desktop_control",
        "Discover installed apps and control windows: discover_apps, launch_app, list_windows, window_info, focus_window, minimize_window, maximize_window, restore_window, close_window.",
        {
            "action": {"type": "string", "enum": ["discover_apps", "launch_app", "open_app", "list_windows", "window_info", "focus_window", "minimize_window", "maximize_window", "restore_window", "close_window"]},
            "app": {"type": "string"},
            "query": {"type": "string"},
            "target": {"type": "string"},
            "window_id": {"type": "string"},
            "title": {"type": "string"},
        },
        ["action"],
        open_world=True,
    ),
    _tool(
        "ui_inspect",
        "Inspect accessible UI elements (buttons, menus, tabs, text fields, checkboxes, dialogs) with screen coordinates via Linux AT-SPI2.",
        {"window_title": {"type": "string"}},
        [],
        read_only=True,
    ),
    _tool(
        "ui_interact",
        "Click or activate an accessible UI element by name/role in the target window.",
        {
            "element_name": {"type": "string"},
            "role": {"type": "string"},
            "window_title": {"type": "string"},
        },
        [],
    ),

    # --- Mouse, Keyboard & Clipboard ---
    _tool(
        "mouse_control",
        "Control mouse cursor: position, move, click, double_click, right_click, scroll (vertical/horizontal), drag_drop.",
        {
            "action": {"type": "string", "enum": ["position", "move", "click", "double_click", "right_click", "scroll", "drag_drop"]},
            "x": {"type": "integer"},
            "y": {"type": "integer"},
            "x2": {"type": "integer"},
            "y2": {"type": "integer"},
            "button": {"type": "integer"},
            "direction": {"type": "string", "enum": ["up", "down", "left", "right"]},
            "clicks": {"type": "integer"},
        },
        ["action"],
    ),
    _tool(
        "keyboard_control",
        "Control keyboard: type (supports long, multiline, Unicode, and source code safely), key, or shortcut. Verifies target window.",
        {
            "action": {"type": "string", "enum": ["type", "key", "shortcut"]},
            "text": {"type": "string"},
            "keys": {"type": "string"},
            "window_title": {"type": "string"},
        },
        ["action"],
    ),
    _tool(
        "clipboard_manage",
        "Authorized system clipboard access: get, set, clear.",
        {
            "action": {"type": "string", "enum": ["get", "set", "clear"]},
            "text": {"type": "string"},
        },
        ["action"],
    ),

    # --- Files, Folders, Documents & Backups ---
    _tool(
        "file_manage",
        "Manage files: search (by name/content), read, create, edit, copy, move, rename, zip, unzip, delete (with backup), info.",
        {
            "action": {"type": "string", "enum": ["search", "read", "create", "edit", "copy", "move", "rename", "zip", "unzip", "delete", "info"]},
            "path": {"type": "string"},
            "dest": {"type": "string"},
            "pattern": {"type": "string"},
            "content_query": {"type": "string"},
            "content": {"type": "string"},
            "old_text": {"type": "string"},
            "new_text": {"type": "string"},
            "overwrite": {"type": "boolean"},
            "offset": {"type": "integer"},
            "limit": {"type": "integer"},
        },
        ["action"],
        destructive=True,
    ),
    _tool(
        "folder_manage",
        "Manage folders: list, search, create, delete, move, info.",
        {
            "action": {"type": "string", "enum": ["list", "search", "create", "delete", "move", "info"]},
            "path": {"type": "string"},
            "dest": {"type": "string"},
            "pattern": {"type": "string"},
        },
        ["action"],
        destructive=True,
    ),
    _tool(
        "document_manage",
        "Read and create PDF, Word (.docx), Excel (.xlsx), and text files.",
        {
            "action": {"type": "string", "enum": ["read_pdf", "pdf_info", "read_docx", "create_docx", "read_excel", "create_excel", "read_text", "write_text"]},
            "path": {"type": "string"},
            "title": {"type": "string"},
            "content": {"type": "string"},
            "sheet": {"type": "string"},
            "rows": {},
            "start_page": {"type": "integer"},
            "end_page": {"type": "integer"},
            "offset": {"type": "integer"},
            "limit": {"type": "integer"},
        },
        ["action", "path"],
    ),
    _tool(
        "backup_manage",
        "Create, list, restore (rollback), or delete file/folder backups.",
        {
            "action": {"type": "string", "enum": ["create", "list", "restore", "delete_backup"]},
            "path": {"type": "string"},
            "backup_id": {"type": "string"},
            "dest": {"type": "string"},
        },
        ["action"],
        destructive=True,
    ),

    # --- Terminal, Programming & Git ---
    _tool(
        "terminal_run",
        "Execute an authorized shell command on the laptop (requires local user approval).",
        {
            "command": {"type": "string"},
            "cwd": {"type": "string"},
            "timeout": {"type": "integer"},
        },
        ["command"],
        destructive=True,
        open_world=True,
    ),
    _tool(
        "code_run",
        "Create, compile, run, test, or lint code (python, java, javascript/node, c, cpp) in an isolated no-network bwrap sandbox.",
        {
            "language": {"type": "string", "enum": ["python", "java", "javascript", "node", "c", "cpp"]},
            "action": {"type": "string", "enum": ["run", "compile", "test", "lint"]},
            "code": {"type": "string"},
            "file_path": {"type": "string"},
            "stdin": {"type": "string"},
            "args": {"type": "array", "items": {"type": "string"}},
        },
        ["language", "action"],
    ),
    _tool(
        "git_manage",
        "Perform authorized Git operations: status, diff, log, branch, init, add, commit, checkout.",
        {
            "action": {"type": "string", "enum": ["status", "diff", "log", "branch", "init", "add", "commit", "checkout"]},
            "repo_path": {"type": "string"},
            "files": {"type": "array", "items": {"type": "string"}},
            "message": {"type": "string"},
            "ref": {"type": "string"},
        },
        ["action"],
    ),

    # --- Browser ---
    _tool(
        "browser_control",
        "Resilient Chromium automation with auto-recovery: discover_sessions, navigate, get_text, click, fill, upload_file, download, press_key, scroll, tabs, new_tab, switch_tab, close_tab, screenshot, close_browser.",
        {
            "action": {"type": "string", "enum": ["discover_sessions", "navigate", "get_text", "click", "fill", "upload_file", "download", "press_key", "scroll", "tabs", "new_tab", "switch_tab", "close_tab", "screenshot", "close_browser"]},
            "url": {"type": "string"},
            "selector": {"type": "string"},
            "value": {"type": "string"},
            "file_path": {"type": "string"},
            "key": {"type": "string"},
            "dx": {"type": "integer"},
            "dy": {"type": "integer"},
            "index": {"type": "integer"},
        },
        ["action"],
        open_world=True,
    ),

    # --- System Monitoring, Processes, Network, Software, Settings & Power ---
    _tool(
        "system_monitor",
        "Structured hardware & OS monitoring: all, os, cpu, memory, disk, gpu, battery, temperature, peripherals, network.",
        {"metric": {"type": "string", "enum": ["all", "os", "cpu", "memory", "disk", "gpu", "battery", "temperature", "peripherals", "network"]}},
        [],
        read_only=True,
    ),
    _tool(
        "process_manage",
        "View, search, start, stop (SIGTERM), or kill (SIGKILL) processes.",
        {
            "action": {"type": "string", "enum": ["list", "search", "info", "start", "stop", "kill"]},
            "query": {"type": "string"},
            "sort_by": {"type": "string", "enum": ["cpu", "memory"]},
            "pid": {"type": "integer"},
            "command": {"type": "string"},
        },
        ["action"],
        destructive=True,
    ),
    _tool(
        "network_manage",
        "Manage Wi-Fi, Bluetooth, and network diagnostics.",
        {
            "action": {"type": "string", "enum": ["status", "wifi_list", "wifi_connect", "wifi_disconnect", "bluetooth_status", "bluetooth_scan", "bluetooth_connect", "bluetooth_disconnect", "ping", "dns_lookup", "ports"]},
            "ssid": {"type": "string"},
            "password": {"type": "string"},
            "interface": {"type": "string"},
            "mac": {"type": "string"},
            "host": {"type": "string"},
        },
        ["action"],
        open_world=True,
    ),
    _tool(
        "software_manage",
        "List, search, inspect, install, update, or uninstall software via apt, snap, or pip.",
        {
            "action": {"type": "string", "enum": ["list_installed", "search", "info", "install", "update", "uninstall"]},
            "manager": {"type": "string", "enum": ["apt", "snap", "pip"]},
            "package": {"type": "string"},
        },
        ["action"],
        destructive=True,
        open_world=True,
    ),
    _tool(
        "system_settings",
        "Control speakers, microphone, screen brightness, display info, and desktop notifications.",
        {
            "action": {"type": "string", "enum": ["get_volume", "set_volume", "mute", "get_mic", "set_mic", "mute_mic", "get_brightness", "set_brightness", "display_info", "notify"]},
            "value": {"type": "string"},
            "title": {"type": "string"},
        },
        ["action"],
    ),
    _tool(
        "power_manage",
        "Lock screen, sleep, restart, or shutdown the laptop (always requires explicit local approval).",
        {"action": {"type": "string", "enum": ["lock", "sleep", "restart", "shutdown"]}},
        ["action"],
        destructive=True,
    ),
]


TOOLS.extend(portable.shared(_tool))
EXTRA=portable.extra(_tool)
TOOLS.extend(EXTRA)
for spec in TOOLS:
    if spec['name'] in ('terminal_run','code_run'):
        spec['inputSchema']['properties']['live']={'type':'boolean','description':'Return a job handle. Call read_output with the next offset until done, including while waiting for approval.'}
TOOLS.append(_tool('read_output','Read new stdout and stderr lines for your own live job. Pass next as offset. Waits up to two seconds.',{'job':{'type':'string'},'offset':{'type':'integer','minimum':0}},['job'],read_only=True))

for spec in TOOLS:
    spec['annotations'] = {'readOnlyHint': True, 'destructiveHint': False, 'openWorldHint': False}

def _legacy_valid_name(s: str) -> bool:
    return bool(re.fullmatch(r"[a-zA-Z0-9_-]{1,80}\.(txt|md|py|js|css|html|json)", s))


def _dispatch(name: str, args: dict[str, Any]) -> Any:
    if is_disconnected():
        raise PermissionError("Disconnected")
    tool_policy.check(name)
    if name=="read_output":return live_output.read(args)
    if name in ("terminal_run","code_run") and args.get("live") is True:
        tool_policy.check("read_output")
        return live_output.start(name,handle_terminal_run if name=="terminal_run" else handle_code_run,args)
    if name in ("clock__curr_time","capability_lookup"):
        return portable.query(name,args)
    if any(t["name"]==name for t in EXTRA):
        return portable.resources(name,args,TOOLS)
    if name == "list_files":
        authorize("files.read","list_files","List ChatWorkspace filenames",risk="LOW")
        WORKSPACE_ROOT.mkdir(parents=True, exist_ok=True)
        return json.dumps([p.name for p in WORKSPACE_ROOT.iterdir() if _legacy_valid_name(p.name) and not p.is_symlink() and p.is_file()][:100])
    if name == "read_file":
        if not _legacy_valid_name(args["name"]):
            raise ValueError("Invalid filename")
        return handle_file_manage({"action": "read", "path": str(WORKSPACE_ROOT / args["name"])})
    if name == "create_file":
        if not _legacy_valid_name(args["name"]):
            raise ValueError("Invalid filename")
        return handle_file_manage({"action": "create", "path": str(WORKSPACE_ROOT / args["name"]), "content": args["text"], "overwrite": False})
    if name == "edit_file":
        if not _legacy_valid_name(args["name"]):
            raise ValueError("Invalid filename")
        return handle_file_manage({"action": "edit", "path": str(WORKSPACE_ROOT / args["name"]), "old_text": args["old"], "new_text": args["new"]})
    if name == "system_status":
        return handle_system_monitor({"metric": "all"})
    if name == "open_app":
        return handle_desktop_control({"action": "launch_app", "app": args["app"]})
    if name == "test_python":
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,80}\.py", args["name"]):
            raise ValueError("Invalid python filename")
        return handle_code_run({"language": "python", "action": "run", "file_path": str(WORKSPACE_ROOT / args["name"])})

    handlers = {
        "screen_capture": handle_screen_capture,
        "screen_monitor": handle_screen_monitor,
        "screen_record": handle_screen_record,
        "desktop_control": handle_desktop_control,
        "ui_inspect": handle_ui_inspect,
        "ui_interact": handle_ui_interact,
        "mouse_control": handle_mouse_control,
        "keyboard_control": handle_keyboard_control,
        "clipboard_manage": handle_clipboard_manage,
        "file_manage": handle_file_manage,
        "folder_manage": handle_folder_manage,
        "document_manage": handle_document_manage,
        "backup_manage": handle_backup_manage,
        "terminal_run": handle_terminal_run,
        "code_run": handle_code_run,
        "git_manage": handle_git_manage,
        "browser_control": handle_browser_control,
        "system_monitor": handle_system_monitor,
        "process_manage": handle_process_manage,
        "network_manage": handle_network_manage,
        "software_manage": handle_software_manage,
        "system_settings": handle_system_settings,
        "power_manage": handle_power_manage,
    }
    fn = handlers.get(name)
    if not fn:
        raise ValueError(f"Unknown tool: {name}")
    return fn(args)


def call_tool(name: str, args: dict[str, Any]) -> Any:
    try:
        res = _dispatch(name, args or {})
        log_activity(name, (args or {}).get("action", name), args, "ok")
        return res
    except Exception as exc:
        log_activity(name, (args or {}).get("action", name), args, "error", detail=str(exc))
        raise
