"""File, Folder, Document, ZIP Archive, and Backup & Recovery management."""

from __future__ import annotations

import fnmatch
import json
import os
import shutil
import time
import zipfile
from pathlib import Path
from typing import Any

from security import BACKUP_ROOT, WORKSPACE_ROOT, authorize, is_sensitive_path, redact_secrets, resolve_safe_path

MAX_READ_BYTES = 100_000
MAX_WRITE_BYTES = 500_000
MAX_LIST_ITEMS = 200


def _in_workspace(p: Path) -> bool:
    try:
        return str(p.resolve()).startswith(str(WORKSPACE_ROOT.resolve()))
    except Exception:
        return False


def _make_backup(target: Path, reason: str = "auto") -> Path | None:
    if not target.exists():
        return None
    BACKUP_ROOT.mkdir(parents=True, exist_ok=True)
    ts = time.strftime("%Y%m%d_%H%M%S")
    dest = BACKUP_ROOT / f"{ts}_{target.name}"
    counter = 1
    while dest.exists():
        dest = BACKUP_ROOT / f"{ts}_{counter}_{target.name}"
        counter += 1

    if target.is_dir():
        shutil.copytree(target, dest, symlinks=False)
    else:
        shutil.copy2(target, dest)

    meta = {
        "id": dest.name,
        "original_path": str(target.resolve()),
        "backup_path": str(dest),
        "is_dir": target.is_dir(),
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "reason": reason,
    }
    manifest = BACKUP_ROOT / "manifest.jsonl"
    with manifest.open("a", encoding="utf-8") as f:
        f.write(json.dumps(meta) + "\n")
    return dest


def handle_file_manage(args: dict[str, Any]) -> str:
    action = args["action"]
    for_write = action in ("create", "edit", "copy", "move", "rename", "delete", "zip", "unzip")
    path = resolve_safe_path(args.get("path"), for_write=for_write and action not in ("copy", "zip", "unzip"))

    if action == "info":
        authorize("files.read", "info", f"File info: {path}", sensitive=not _in_workspace(path), risk="LOW")
        if not path.exists():
            raise FileNotFoundError(f"Not found: {path}")
        st = path.stat()
        return json.dumps({
            "path": str(path),
            "is_file": path.is_file(),
            "is_dir": path.is_dir(),
            "size": st.st_size,
            "modified": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(st.st_mtime)),
            "mode": oct(st.st_mode & 0o777),
        }, indent=2)

    if action == "read":
        authorize("files.read", "read", f"Read file: {path}", sensitive=not _in_workspace(path), risk="LOW")
        if not path.is_file():
            raise FileNotFoundError(f"Not a file: {path}")
        offset = int(args.get("offset") or 0)
        limit = min(int(args.get("limit") or MAX_READ_BYTES), MAX_READ_BYTES)
        with open(path, "rb") as f:
            f.seek(max(0, offset))
            raw = f.read(limit)
        return redact_secrets(raw.decode("utf-8", errors="replace"))

    if action == "search":
        pattern = args.get("pattern") or "*"
        content_q = (args.get("content_query") or "").strip()
        authorize("files.read", "search", f"Search files '{pattern}' in {path}", sensitive=not _in_workspace(path), risk="LOW")
        matches: list[str] = []
        for root_dir, dirs, files in os.walk(path):
            dirs[:] = [d for d in dirs if not d.startswith(".") and not is_sensitive_path(Path(root_dir) / d)]
            for fn in files:
                fp = Path(root_dir) / fn
                if fnmatch.fnmatch(fn, pattern) and not is_sensitive_path(fp):
                    if content_q:
                        try:
                            if fp.stat().st_size > 2_000_000:
                                continue
                            if content_q not in fp.read_text(encoding="utf-8", errors="ignore"):
                                continue
                        except Exception:
                            continue
                    matches.append(str(fp))
                    if len(matches) >= MAX_LIST_ITEMS:
                        return json.dumps(matches, indent=2)
        return json.dumps(matches, indent=2)

    if action == "create":
        content = args.get("content", "")
        if len(content.encode("utf-8")) > MAX_WRITE_BYTES:
            raise ValueError("Content exceeds 500KB limit")
        overwrite = bool(args.get("overwrite", False))
        authorize("files.write", "create", f"Create file: {path} (overwrite={overwrite})", sensitive=(overwrite or not _in_workspace(path)), risk="MEDIUM")
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            if not overwrite:
                raise FileExistsError(f"File already exists: {path}")
            _make_backup(path, "create_overwrite")
        path.write_text(content, encoding="utf-8")
        return json.dumps({"created": str(path), "bytes": len(content.encode("utf-8"))})

    if action == "edit":
        old_text = args.get("old_text", "")
        new_text = args.get("new_text", "")
        if not old_text:
            raise ValueError("old_text is required for edit")
        authorize("files.write", "edit", f"Edit file: {path}", sensitive=not _in_workspace(path), risk="MEDIUM")
        if not path.is_file():
            raise FileNotFoundError(f"Not a file: {path}")
        current = path.read_text(encoding="utf-8")
        count = current.count(old_text)
        if count != 1:
            raise ValueError(f"old_text matched {count} times (must match exactly once)")
        bak = _make_backup(path, "edit")
        updated = current.replace(old_text, new_text, 1)
        if len(updated.encode("utf-8")) > MAX_WRITE_BYTES:
            raise ValueError("Edited content exceeds 500KB limit")
        path.write_text(updated, encoding="utf-8")
        return json.dumps({"edited": str(path), "backup": bak.name if bak else None})

    if action in ("copy", "move", "rename"):
        dest_raw = args.get("dest")
        if not dest_raw:
            raise ValueError("dest is required")
        dest = resolve_safe_path(dest_raw, for_write=True)
        authorize("files.write", action, f"{action.title()} {path} -> {dest}", sensitive=True, risk="MEDIUM")
        if not path.exists():
            raise FileNotFoundError(f"Source not found: {path}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.exists():
            _make_backup(dest, f"{action}_dest_overwrite")
        if action == "copy":
            if path.is_dir():
                shutil.copytree(path, dest, dirs_exist_ok=True)
            else:
                shutil.copy2(path, dest)
        else:
            if path.is_file():
                _make_backup(path, action)
            shutil.move(str(path), str(dest))
        return json.dumps({"action": action, "src": str(path), "dest": str(dest)})

    if action == "zip":
        dest_raw = args.get("dest")
        if not dest_raw:
            raise ValueError("dest zip path is required")
        dest = resolve_safe_path(dest_raw, for_write=True)
        authorize("files.write", "zip", f"Compress {path} -> {dest}", sensitive=not _in_workspace(dest), risk="LOW")
        if not path.exists():
            raise FileNotFoundError(f"Source not found: {path}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as zf:
            if path.is_file():
                zf.write(path, arcname=path.name)
            else:
                for root_d, _, files in os.walk(path):
                    for fn in files:
                        fp = Path(root_d) / fn
                        if not is_sensitive_path(fp):
                            zf.write(fp, arcname=str(fp.relative_to(path.parent)))
        return json.dumps({"zipped": str(dest), "size": dest.stat().st_size})

    if action == "unzip":
        dest = resolve_safe_path(args.get("dest") or str(path.parent), for_write=True)
        authorize("files.write", "unzip", f"Extract {path} -> {dest}", sensitive=True, risk="MEDIUM")
        if not path.is_file():
            raise FileNotFoundError(f"Zip not found: {path}")
        dest.mkdir(parents=True, exist_ok=True)
        extracted = []
        with zipfile.ZipFile(path, "r") as zf:
            for member in zf.infolist():
                target_p = (dest / member.filename).resolve()
                if not str(target_p).startswith(str(dest.resolve())):
                    raise PermissionError(f"Zip slip blocked: {member.filename}")
                zf.extract(member, dest)
                extracted.append(member.filename)
        return json.dumps({"extracted_to": str(dest), "files": extracted[:100]})

    if action == "delete":
        if path.is_dir():
            return handle_folder_manage({"action": "delete", "path": str(path)})
        authorize("files.delete", "delete", f"DELETE file: {path}", sensitive=True, risk="HIGH", allow_session_cache=False)
        if not path.exists():
            raise FileNotFoundError(f"Not found: {path}")
        bak = _make_backup(path, "delete")
        path.unlink()
        return json.dumps({"deleted": str(path), "backup": bak.name if bak else None})

    raise ValueError(f"Unknown file action: {action}")


def handle_folder_manage(args: dict[str, Any]) -> str:
    action = args["action"]
    path = resolve_safe_path(args.get("path"), for_write=action in ("create", "delete", "move"))

    if action == "list":
        authorize("files.read", "folder_list", f"List folder: {path}", sensitive=not _in_workspace(path), risk="LOW")
        if not path.is_dir():
            raise NotADirectoryError(f"Not a directory: {path}")
        items = []
        for entry in sorted(path.iterdir(), key=lambda e: (not e.is_dir(), e.name.lower()))[:MAX_LIST_ITEMS]:
            if is_sensitive_path(entry):
                continue
            try:
                st = entry.stat()
                items.append({
                    "name": entry.name,
                    "type": "dir" if entry.is_dir() else "file",
                    "size": st.st_size if entry.is_file() else None,
                })
            except Exception:
                items.append({"name": entry.name, "type": "unknown"})
        return json.dumps({"path": str(path), "items": items}, indent=2)

    if action == "search":
        pattern = args.get("pattern") or "*"
        authorize("files.read", "folder_search", f"Search folders matching '{pattern}' in {path}", sensitive=not _in_workspace(path), risk="LOW")
        matches: list[str] = []
        for root_dir, dirs, _ in os.walk(path):
            dirs[:] = [d for d in dirs if not d.startswith(".") and not is_sensitive_path(Path(root_dir) / d)]
            for d in dirs:
                dp = Path(root_dir) / d
                if fnmatch.fnmatch(d, pattern):
                    matches.append(str(dp))
                    if len(matches) >= MAX_LIST_ITEMS:
                        return json.dumps(matches, indent=2)
        return json.dumps(matches, indent=2)

    if action == "create":
        authorize("files.write", "folder_create", f"Create folder: {path}", sensitive=not _in_workspace(path), risk="LOW")
        path.mkdir(parents=True, exist_ok=True)
        return json.dumps({"created_folder": str(path)})

    if action == "move":
        dest = resolve_safe_path(args.get("dest"), for_write=True)
        authorize("files.write", "folder_move", f"Move folder {path} -> {dest}", sensitive=True, risk="MEDIUM")
        if not path.is_dir():
            raise NotADirectoryError(f"Not a directory: {path}")
        shutil.move(str(path), str(dest))
        return json.dumps({"moved_from": str(path), "moved_to": str(dest)})

    if action == "delete":
        authorize("files.delete", "folder_delete", f"DELETE folder recursively: {path}", sensitive=True, risk="HIGH", allow_session_cache=False)
        if not path.is_dir():
            raise NotADirectoryError(f"Not a directory: {path}")
        if path.resolve() in (Path.home().resolve(), WORKSPACE_ROOT.resolve(), Path("/")):
            raise PermissionError("Refusing to delete root/home/workspace directory")
        bak = _make_backup(path, "folder_delete")
        shutil.rmtree(path)
        return json.dumps({"deleted_folder": str(path), "backup": bak.name if bak else None})

    if action == "info":
        authorize("files.read", "folder_info", f"Folder info: {path}", sensitive=not _in_workspace(path), risk="LOW")
        if not path.is_dir():
            raise NotADirectoryError(f"Not a directory: {path}")
        count = sum(1 for _ in path.iterdir())
        return json.dumps({"path": str(path), "entry_count": count}, indent=2)

    raise ValueError(f"Unknown folder action: {action}")


def handle_document_manage(args: dict[str, Any]) -> str:
    action = args["action"]
    is_write = action in ("create_docx", "create_excel", "write_text")
    path = resolve_safe_path(args.get("path"), for_write=is_write)

    if action in ("read_pdf", "pdf_info"):
        authorize("files.read", action, f"Read PDF: {path}", sensitive=not _in_workspace(path), risk="LOW")
        import pymupdf
        doc = pymupdf.open(str(path))
        if action == "pdf_info":
            return json.dumps({"pages": len(doc), "metadata": doc.metadata}, indent=2)
        start_page = max(1, int(args.get("start_page") or 1))
        end_page = min(len(doc), int(args.get("end_page") or start_page + 9))
        pages = [f"--- Page {pno + 1} ---\n{doc[pno].get_text()}" for pno in range(start_page - 1, end_page)]
        return json.dumps({
            "untrusted_external_content": not _in_workspace(path),
            "path": str(path),
            "text": redact_secrets("\n".join(pages)[:MAX_READ_BYTES]),
        }, indent=2)

    if action == "read_docx":
        authorize("files.read", action, f"Read Word document: {path}", sensitive=not _in_workspace(path), risk="LOW")
        import docx
        d = docx.Document(str(path))
        parts = [p.text for p in d.paragraphs if p.text.strip()]
        for tbl in d.tables:
            for row in tbl.rows:
                parts.append(" | ".join(c.text.strip() for c in row.cells))
        return json.dumps({
            "untrusted_external_content": not _in_workspace(path),
            "path": str(path),
            "text": redact_secrets("\n".join(parts)[:MAX_READ_BYTES]),
        }, indent=2)

    if action == "create_docx":
        authorize("files.write", action, f"Create Word document: {path}", sensitive=not _in_workspace(path), risk="MEDIUM")
        import docx
        if path.exists():
            _make_backup(path, "create_docx")
        path.parent.mkdir(parents=True, exist_ok=True)
        d = docx.Document()
        if args.get("title"):
            d.add_heading(str(args["title"]), level=1)
        for line in str(args.get("content", "")).splitlines():
            d.add_paragraph(line)
        d.save(str(path))
        return json.dumps({"created_docx": str(path)})

    if action == "read_excel":
        authorize("files.read", action, f"Read Excel workbook: {path}", sensitive=not _in_workspace(path), risk="LOW")
        import openpyxl
        wb = openpyxl.load_workbook(str(path), data_only=True, read_only=True)
        sheet_name = args.get("sheet") or wb.sheetnames[0]
        ws = wb[sheet_name]
        rows = []
        for idx, row in enumerate(ws.iter_rows(values_only=True)):
            if idx >= 200:
                break
            rows.append(list(row))
        return redact_secrets(json.dumps({"sheets": wb.sheetnames, "active": sheet_name, "rows": rows}, default=str, indent=2)[:MAX_READ_BYTES])

    if action == "create_excel":
        authorize("files.write", action, f"Create Excel workbook: {path}", sensitive=not _in_workspace(path), risk="MEDIUM")
        import openpyxl
        if path.exists():
            _make_backup(path, "create_excel")
        path.parent.mkdir(parents=True, exist_ok=True)
        wb = openpyxl.Workbook()
        ws = wb.active
        if args.get("sheet"):
            ws.title = str(args["sheet"])[:31]
        rows = args.get("rows") or []
        if isinstance(rows, str):
            rows = json.loads(rows)
        for r in rows:
            ws.append(list(r))
        wb.save(str(path))
        return json.dumps({"created_excel": str(path)})

    if action == "read_text":
        return handle_file_manage({"action": "read", "path": str(path), "offset": args.get("offset"), "limit": args.get("limit")})

    if action == "write_text":
        return handle_file_manage({"action": "create", "path": str(path), "content": args.get("content", ""), "overwrite": True})

    raise ValueError(f"Unknown document action: {action}")


def handle_backup_manage(args: dict[str, Any]) -> str:
    action = args["action"]
    BACKUP_ROOT.mkdir(parents=True, exist_ok=True)
    manifest = BACKUP_ROOT / "manifest.jsonl"

    if action == "create":
        target = resolve_safe_path(args.get("path"))
        authorize("files.write", "backup_create", f"Create backup of {target}", sensitive=False, risk="LOW")
        bak = _make_backup(target, "manual")
        if not bak:
            raise FileNotFoundError(f"Target not found: {target}")
        return json.dumps({"backup_id": bak.name})

    if action == "list":
        authorize("files.read", "backup_list", "List available backups", sensitive=False, risk="LOW")
        if not manifest.exists():
            return "[]"
        entries = [json.loads(line) for line in manifest.read_text(encoding="utf-8").splitlines() if line.strip()]
        return json.dumps(entries[-50:], indent=2)

    if action == "restore":
        bid = args.get("backup_id", "").strip()
        if not bid or not manifest.exists():
            raise ValueError("Valid backup_id is required")
        entries = [json.loads(line) for line in manifest.read_text(encoding="utf-8").splitlines() if line.strip()]
        match = next((e for e in reversed(entries) if e["id"] == bid), None)
        if not match:
            raise FileNotFoundError(f"Backup ID not found: {bid}")
        orig = resolve_safe_path(args.get("dest") or match["original_path"], default_to_workspace=False, for_write=True)
        bak_path = Path(match["backup_path"])
        if not bak_path.exists():
            raise FileNotFoundError(f"Backup data missing: {bak_path}")
        authorize("files.write", "backup_restore", f"Restore backup {bid} -> {orig}", sensitive=True, risk="MEDIUM")
        if orig.exists():
            _make_backup(orig, "pre_restore")
        orig.parent.mkdir(parents=True, exist_ok=True)
        if bak_path.is_dir():
            if orig.exists():
                shutil.rmtree(orig)
            shutil.copytree(bak_path, orig)
        else:
            shutil.copy2(bak_path, orig)
        return json.dumps({"restored": bid, "to": str(orig)})

    if action == "delete_backup":
        bid = args.get("backup_id", "").strip()
        authorize("files.delete", "delete_backup", f"Delete backup {bid}", sensitive=True, risk="MEDIUM")
        bak_path = (BACKUP_ROOT / bid).resolve()
        if not str(bak_path).startswith(str(BACKUP_ROOT.resolve())) or not bak_path.exists():
            raise FileNotFoundError(f"Backup not found: {bid}")
        if bak_path.is_dir():
            shutil.rmtree(bak_path)
        else:
            bak_path.unlink()
        return json.dumps({"deleted_backup": bid})

    raise ValueError(f"Unknown backup action: {action}")
