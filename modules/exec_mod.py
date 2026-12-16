"""Terminal execution, Git operations, and isolated Programming sandbox (Python, Java, JS, C, C++)."""

from __future__ import annotations

import json
import live_output
import os
import re
import subprocess as sp
import tempfile
from pathlib import Path
from typing import Any

from security import (
    authorize,
    check_terminal_command_safe,
    redact_secrets,
    resolve_safe_path,
)

MAX_OUTPUT_CHARS = 16000


def handle_terminal_run(args: dict[str, Any]) -> str:
    cmd = (args.get("command") or "").strip()
    if not cmd:
        raise ValueError("command is required")
    check_terminal_command_safe(cmd)

    cwd = resolve_safe_path(args.get("cwd"), default_to_workspace=True)
    if not cwd.is_dir():
        raise NotADirectoryError(f"cwd is not a directory: {cwd}")

    timeout = min(max(1, int(args.get("timeout") or 30)), 120)
    authorize(
        "terminal.execute",
        "run",
        f"Run terminal command in {cwd}:\n$ {cmd}",
        sensitive=True,
        risk="HIGH",
        allow_session_cache=False,
    )

    env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "USER", "LANG", "LC_ALL", "DISPLAY", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "TERM")}
    proc = live_output.run(
        ["/bin/bash", "-lc", cmd],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    return json.dumps({
        "exit_code": proc.returncode,
        "cwd": str(cwd),
        "stdout": redact_secrets(proc.stdout[:10000]),
        "stderr": redact_secrets(proc.stderr[:6000]),
    }, indent=2)


def handle_git_manage(args: dict[str, Any]) -> str:
    action = (args.get("action") or "status").lower()
    repo = resolve_safe_path(args.get("repo_path"), default_to_workspace=True, for_write=action in ("init", "add", "commit", "checkout"))
    read_only = action in ("status", "diff", "log", "branch")
    authorize(
        "terminal.execute",
        f"git.{action}",
        f"Git {action} in {repo}",
        sensitive=not read_only,
        risk="LOW" if read_only else "MEDIUM",
    )

    if action == "status":
        cmd = ["git", "status", "-sb"]
    elif action == "diff":
        cmd = ["git", "diff", "--stat"]
    elif action == "log":
        cmd = ["git", "log", "-n", "15", "--oneline"]
    elif action == "branch":
        cmd = ["git", "branch", "-a"]
    elif action == "init":
        cmd = ["git", "init"]
    elif action == "add":
        files = args.get("files") or ["."]
        if isinstance(files, str):
            files = [files]
        cmd = ["git", "add", *map(str, files)]
    elif action == "commit":
        msg = (args.get("message") or "").strip()
        if not msg:
            raise ValueError("commit message is required")
        cmd = ["git", "commit", "-m", msg]
    elif action == "checkout":
        ref = (args.get("ref") or "").strip()
        if not ref:
            raise ValueError("ref/branch is required")
        cmd = ["git", "checkout", ref]
    else:
        raise ValueError(f"Unsupported git action: {action}")

    proc = live_output.run(cmd, cwd=str(repo), capture_output=True, text=True, timeout=15)
    return json.dumps({
        "exit_code": proc.returncode,
        "stdout": redact_secrets(proc.stdout[:10000]),
        "stderr": redact_secrets(proc.stderr[:4000]),
    }, indent=2)


def _bwrap_base(work_dir: str | None = None, as_limit: int = 2147483648) -> list[str]:
    cmd = [
        "prlimit",
        "--cpu=10",
        f"--as={as_limit}",
        "--fsize=2097152",
        "--",
        "bwrap",
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--ro-bind", "/usr", "/usr",
        "--ro-bind", "/bin", "/bin",
        "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/lib64", "/lib64",
        "--ro-bind", "/etc/alternatives", "/etc/alternatives",
        "--proc", "/proc",
        "--dev", "/dev",
        "--tmpfs", "/tmp",
        "--clearenv",
        "--setenv", "PATH", "/usr/local/bin:/usr/bin:/bin",
        "--setenv", "HOME", "/tmp",
    ]
    if work_dir:
        cmd.extend(["--bind", work_dir, "/work", "--chdir", "/work"])
    else:
        cmd.extend(["--chdir", "/tmp"])
    return cmd


def handle_code_run(args: dict[str, Any]) -> str:
    language = (args.get("language") or "python").lower()
    action = (args.get("action") or "run").lower()
    code = args.get("code")
    file_path = args.get("file_path")
    stdin_data = args.get("stdin") or ""
    extra_args = args.get("args") or []
    if isinstance(extra_args, str):
        extra_args = extra_args.split()

    if language not in ("python", "c", "cpp", "node", "javascript", "java"):
        raise ValueError("language must be one of: python, c, cpp, node, javascript, java")
    if language == "javascript":
        language = "node"
    if action not in ("run", "compile", "test", "lint"):
        raise ValueError("action must be one of: run, compile, test, lint")

    authorize("terminal.execute", f"code.{language}.{action}", f"Sandboxed {language} {action}", sensitive=False, risk="LOW")

    if file_path and not code:
        p = resolve_safe_path(file_path)
        if not p.is_file():
            raise FileNotFoundError(f"Code file not found: {p}")
        code = p.read_text(encoding="utf-8", errors="replace")

    if not code:
        raise ValueError("Either 'code' or 'file_path' is required")
    if len(code.encode("utf-8")) > 200_000:
        raise ValueError("Code exceeds 200KB sandbox limit")

    with tempfile.TemporaryDirectory(prefix="mcp_sandbox_") as tmpdir:
        if language == "java":
            m = re.search(r"public\s+class\s+([A-Za-z_][A-Za-z0-9_]*)", code)
            cls_name = m.group(1) if m else "Main"
            src_name = f"{cls_name}.java"
        else:
            ext_map = {"python": "main.py", "c": "main.c", "cpp": "main.cpp", "node": "main.js"}
            src_name = ext_map[language]

        src_path = Path(tmpdir) / src_name
        src_path.write_text(code, encoding="utf-8")

        as_limit = 4294967296 if language == "java" else 2147483648
        nproc = "32" if language == "java" else "16"

        if language == "python":
            if action == "lint":
                inner = ["/usr/bin/python3", "-m", "py_compile", src_name]
            elif action == "test":
                inner = ["/usr/bin/python3", "-I", "-m", "unittest", src_name]
            else:
                inner = ["/usr/bin/python3", "-I", "-u", src_name, *map(str, extra_args)]

        elif language == "node":
            node_bin = "/usr/local/bin/node" if Path("/usr/local/bin/node").exists() else "/usr/bin/node"
            if action == "lint":
                inner = [node_bin, "--check", src_name]
            else:
                inner = [node_bin, src_name, *map(str, extra_args)]

        elif language == "java":
            comp = live_output.run(
                _bwrap_base(tmpdir, as_limit=as_limit) + ["/usr/bin/javac", src_name],
                capture_output=True,
                text=True,
                timeout=20,
            )
            if comp.returncode != 0 or action in ("compile", "lint"):
                return json.dumps({
                    "language": "java",
                    "stage": "compile",
                    "exit_code": comp.returncode,
                    "stdout": comp.stdout[:4000],
                    "stderr": comp.stderr[:4000],
                }, indent=2)
            inner = ["/usr/bin/java", "-Xmx256m", cls_name, *map(str, extra_args)]

        else:  # c / cpp
            compiler = "/usr/bin/gcc" if language == "c" else "/usr/bin/g++"
            if action == "lint":
                inner = [compiler, "-Wall", "-Wextra", "-fsyntax-only", src_name]
            else:
                comp = live_output.run(
                    _bwrap_base(tmpdir) + [compiler, "-Wall", "-O2", src_name, "-o", "app.out"],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                if comp.returncode != 0 or action == "compile":
                    return json.dumps({
                        "stage": "compile",
                        "exit_code": comp.returncode,
                        "stdout": comp.stdout[:4000],
                        "stderr": comp.stderr[:4000],
                    }, indent=2)
                inner = ["./app.out", *map(str, extra_args)]

        proc = live_output.run(
            _bwrap_base(tmpdir, as_limit=as_limit) + ["/usr/bin/prlimit", f"--nproc={nproc}", "--"] + inner,
            input=stdin_data,
            capture_output=True,
            text=True,
            timeout=15,
        )
        return json.dumps({
            "language": language,
            "action": action,
            "exit_code": proc.returncode,
            "stdout": redact_secrets(proc.stdout[:8000]),
            "stderr": redact_secrets(proc.stderr[:4000]),
        }, indent=2)
