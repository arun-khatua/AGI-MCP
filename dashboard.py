"""Animated Glass-Dark Local Permission & Live Audit Dashboard for AGI MCP."""

from __future__ import annotations

import json
import subprocess
import tkinter as tk
from tkinter import ttk

from security import (
    ACTIVITY_LOG,
    BASE_DIR,
    clear_disconnect,
    ensure_permissions_file,
    get_session_approvals,
    is_disconnected,
    is_realtime_mode,
    revoke_all_session_approvals,
    set_realtime_mode,
    set_scope_permission,
    trigger_emergency_disconnect,
)
from ui_theme import PALETTE, GlassScrollFrame, PulseOrb, bind_glass_hover, fade_in, load_app_logo, make_animated_button


def _read_live_mcp_url() -> str:
    origin_file = BASE_DIR / "origin"
    if not origin_file.exists():
        return "Starting free Cloudflare tunnel..."
    addr = origin_file.read_text(encoding="utf-8").strip()
    return f"{addr}/mcp" if addr else "Starting free Cloudflare tunnel..."


def main() -> None:
    root = tk.Tk()
    root.title("AGI MCP • Glass Command Center")
    root.geometry("860x700+65+45")
    root.configure(bg=PALETTE["bg"])

    style = ttk.Style()
    style.theme_use("clam")
    style.configure("TNotebook", background=PALETTE["bg"], borderwidth=0)
    style.configure("TNotebook.Tab", background=PALETTE["card"], foreground=PALETTE["muted"], padding=(16, 8), font=("Sans", 10, "bold"), borderwidth=0)
    style.map("TNotebook.Tab", background=[("selected", PALETTE["card_alt"])], foreground=[("selected", PALETTE["accent"])])

    # Top Glass Header Card
    header = tk.Frame(root, bg=PALETTE["card"], highlightbackground=PALETTE["border"], highlightthickness=1)
    header.pack(fill="x", padx=16, pady=(14, 8))
    bind_glass_hover(header)

    hdr_inner = tk.Frame(header, bg=PALETTE["card"])
    hdr_inner.pack(fill="x", padx=14, pady=10)

    logo_img = load_app_logo(root, size=34)
    if logo_img:
        tk.Label(hdr_inner, image=logo_img, bg=PALETTE["card"]).pack(side="left", padx=(0, 10))

    orb = PulseOrb(hdr_inner, size=30, color=PALETTE["danger"] if is_disconnected() else PALETTE["success"], bg=PALETTE["card"])
    orb.pack(side="left", padx=(0, 10))

    title_box = tk.Frame(hdr_inner, bg=PALETTE["card"])
    title_box.pack(side="left", fill="x", expand=True)
    tk.Label(title_box, text="AGI MCP — Command Center", fg=PALETTE["text"], bg=PALETTE["card"], font=("Sans", 13, "bold"), anchor="w").pack(fill="x")
    status_var = tk.StringVar()
    tk.Label(title_box, textvariable=status_var, fg=PALETTE["muted"], bg=PALETTE["card"], font=("Sans", 9), anchor="w").pack(fill="x")

    def on_disconnect() -> None:
        if is_disconnected():
            clear_disconnect()
        else:
            trigger_emergency_disconnect("Dashboard emergency disconnect")
        refresh_live()

    disc_btn = make_animated_button(
        hdr_inner,
        "Reconnect" if is_disconnected() else "Emergency Disconnect",
        on_disconnect,
        bg=PALETTE["warn"] if is_disconnected() else PALETTE["danger"],
        hover_bg=PALETTE["warn_hover"] if is_disconnected() else PALETTE["danger_hover"],
        fg="#09090b" if is_disconnected() else "#ffffff",
        font=("Sans", 9, "bold"),
        padx=12,
        pady=6,
    )
    disc_btn.pack(side="right", padx=(6, 0))

    def on_toggle_realtime() -> None:
        set_realtime_mode(not is_realtime_mode())
        refresh_live()

    rt_btn = make_animated_button(
        hdr_inner,
        "Realtime: ON" if is_realtime_mode() else "Realtime: OFF",
        on_toggle_realtime,
        bg=PALETTE["card_alt"],
        hover_bg=PALETTE["border"],
        fg=PALETTE["success"] if is_realtime_mode() else PALETTE["muted"],
        font=("Sans", 9, "bold"),
        padx=12,
        pady=6,
    )
    rt_btn.pack(side="right", padx=6)

    make_animated_button(
        hdr_inner,
        "Revoke Session",
        lambda: (revoke_all_session_approvals(), refresh_live()),
        bg=PALETTE["card_alt"],
        hover_bg=PALETTE["border"],
        fg=PALETTE["text"],
        font=("Sans", 9, "bold"),
        padx=12,
        pady=6,
    ).pack(side="right", padx=6)

    # Live Free Cloudflare Link Glass Card
    link_card = tk.Frame(root, bg=PALETTE["card"], highlightbackground=PALETTE["border"], highlightthickness=1)
    link_card.pack(fill="x", padx=16, pady=(0, 8))
    bind_glass_hover(link_card)

    link_row = tk.Frame(link_card, bg=PALETTE["card"])
    link_row.pack(fill="x", padx=14, pady=8)

    link_left = tk.Frame(link_row, bg=PALETTE["card"])
    link_left.pack(side="left", fill="x", expand=True)
    tk.Label(link_left, text="LIVE MCP LINK (FREE CLOUDFLARE TUNNEL)", fg=PALETTE["muted"], bg=PALETTE["card"], font=("Sans", 8, "bold"), anchor="w").pack(fill="x")
    url_var = tk.StringVar(value=_read_live_mcp_url())
    tk.Label(link_left, textvariable=url_var, fg=PALETTE["accent"], bg=PALETTE["card"], font=("Monospace", 10, "bold"), anchor="w").pack(fill="x", pady=(2, 0))

    def copy_url() -> None:
        u = url_var.get()
        if u.startswith("https://"):
            root.clipboard_clear()
            root.clipboard_append(u)
            copy_url_btn.config(text="Copied!")
            root.after(2000, lambda: copy_url_btn.config(text="Copy Link"))

    copy_url_btn = make_animated_button(
        link_row,
        "Copy Link",
        copy_url,
        bg=PALETTE["accent"],
        hover_bg=PALETTE["accent_hover"],
        fg="#08101c",
        font=("Sans", 9, "bold"),
        padx=12,
        pady=5,
    )
    copy_url_btn.pack(side="right", padx=(8, 0))

    nb = ttk.Notebook(root)
    nb.pack(fill="both", expand=True, padx=16, pady=(2, 14))
    import capability_tab
    capability_tab.build(nb)

    # --- Tab 1: 19 Permission Scopes ---
    tab_perms = tk.Frame(nb, bg=PALETTE["card"], highlightbackground=PALETTE["border"], highlightthickness=1)
    nb.add(tab_perms, text="19 Permission Scopes")

    filter_bar = tk.Frame(tab_perms, bg=PALETTE["card"])
    filter_bar.pack(fill="x", padx=14, pady=(12, 8))
    tk.Label(filter_bar, text="Filter scopes:", fg=PALETTE["muted"], bg=PALETTE["card"], font=("Sans", 9, "bold")).pack(side="left", padx=(0, 8))
    filter_var = tk.StringVar()
    filter_wrap = tk.Frame(filter_bar, bg=PALETTE["bg"], highlightbackground=PALETTE["border"], highlightthickness=1)
    filter_wrap.pack(side="left", fill="x", expand=True)
    bind_glass_hover(filter_wrap)
    tk.Entry(filter_wrap, textvariable=filter_var, bg=PALETTE["bg"], fg=PALETTE["text"], insertbackground=PALETTE["accent"], relief="flat", font=("Sans", 10)).pack(fill="x", padx=8, pady=5)

    from security import set_basic_readings
    basic=tk.BooleanVar(value=ensure_permissions_file()["system.monitor"].get("basic_readings",False))
    tk.Checkbutton(tab_perms,text="Skip prompts for CPU, RAM, battery, temperature, audio levels and brightness readings",
        variable=basic,command=lambda:set_basic_readings(basic.get()),bg=PALETTE["card"],fg=PALETTE["text"],
        selectcolor=PALETTE["bg"],activebackground=PALETTE["card"]).pack(anchor="w",padx=12,pady=3)
    scroll_area = GlassScrollFrame(tab_perms, bg=PALETTE["card"])
    scroll_area.pack(fill="both", expand=True, padx=10, pady=(0, 10))
    inner = scroll_area.inner
    inner.columnconfigure(0, weight=1)

    scope_rows: list[tuple[str, tk.Frame]] = []

    def build_scopes() -> None:
        perms = ensure_permissions_file()
        for row_idx, (scope, cfg) in enumerate(perms.items()):
            row_f = tk.Frame(inner, bg=PALETTE["card_alt"], highlightbackground=PALETTE["border"], highlightthickness=1)
            row_f.grid(row=row_idx, column=0, sticky="ew", padx=6, pady=4)
            bind_glass_hover(row_f)

            en_var = tk.BooleanVar(value=cfg.get("enabled", True))
            ap_var = tk.StringVar(value=cfg.get("approval", "sensitive"))

            tk.Label(row_f, text=scope, fg=PALETTE["accent"], bg=PALETTE["card_alt"], font=("Monospace", 10, "bold"), width=24, anchor="w").pack(side="left", padx=12, pady=8)

            cb = tk.Checkbutton(
                row_f,
                text="Enabled",
                variable=en_var,
                bg=PALETTE["card_alt"],
                fg=PALETTE["success"],
                activebackground=PALETTE["card_alt"],
                activeforeground=PALETTE["text"],
                selectcolor=PALETTE["bg"],
                font=("Sans", 9, "bold"),
                cursor="hand2",
                command=lambda s=scope, v=en_var: set_scope_permission(s, enabled=v.get()),
            )
            cb.pack(side="left", padx=12)

            om = tk.OptionMenu(
                row_f,
                ap_var,
                "auto",
                "sensitive",
                "always",
                command=lambda val, s=scope: set_scope_permission(s, approval=val),
            )
            om.config(bg=PALETTE["bg"], fg=PALETTE["text"], activebackground=PALETTE["border"], highlightthickness=0, relief="flat", width=10, font=("Sans", 9), cursor="hand2")
            om.pack(side="right", padx=12, pady=5)

            scroll_area.bind_children_wheel(row_f)
            scope_rows.append((scope, row_f))

    def apply_filter(*_args) -> None:
        q = filter_var.get().strip().lower()
        for idx, (scope, frame) in enumerate(scope_rows):
            if not q or q in scope.lower():
                frame.grid(row=idx, column=0, sticky="ew", padx=6, pady=4)
            else:
                frame.grid_remove()
        scroll_area.canvas.yview_moveto(0)

    build_scopes()
    filter_var.trace_add("write", apply_filter)

    # --- Tab 2: Live Audit Log ---
    tab_logs = tk.Frame(nb, bg=PALETTE["card"], highlightbackground=PALETTE["border"], highlightthickness=1)
    nb.add(tab_logs, text="Live Audit Log")

    log_wrap = tk.Frame(tab_logs, bg=PALETTE["bg"], highlightbackground=PALETTE["border"], highlightthickness=1)
    log_wrap.pack(fill="both", expand=True, padx=12, pady=12)

    log_sb = tk.Scrollbar(log_wrap, orient="vertical", bg=PALETTE["card_alt"], troughcolor=PALETTE["bg"], activebackground=PALETTE["accent"], highlightthickness=0, bd=0, width=10)
    log_box = tk.Text(log_wrap, bg=PALETTE["bg"], fg=PALETTE["text"], font=("Monospace", 9), relief="flat", padx=10, pady=8, wrap="none", yscrollcommand=log_sb.set)
    log_sb.config(command=log_box.yview)
    log_box.pack(side="left", fill="both", expand=True)
    log_sb.pack(side="right", fill="y")

    log_box.tag_config("ok", foreground=PALETTE["success"])
    log_box.tag_config("error", foreground=PALETTE["danger"])
    log_box.tag_config("ts", foreground=PALETTE["muted"])

    from audit_view import AuditView
    audit=AuditView(root,tab_logs,log_box,ACTIVITY_LOG)
    if "--audit" in __import__("sys").argv:nb.select(tab_logs)

    def refresh_live() -> None:
        disc = is_disconnected()
        rt = is_realtime_mode()
        def running(unit):
            return subprocess.run(['systemctl','--user','is-active','--quiet',unit],timeout=2).returncode==0
        try:
            online=running("arun-mcp-test") and running("arun-cloud-test")
            state="Services running" if online else "Offline"
            if online:
                pid=int(subprocess.check_output(["systemctl","--user","show","arun-mcp-test","-p","MainPID","--value"],timeout=2))
                began=__import__('pathlib').Path(f'/proc/{pid}').stat().st_ctime
                if any(f.stat().st_mtime>began for f in [*BASE_DIR.glob('*.py'),*BASE_DIR.glob('modules/*.py')] if not f.name.startswith(('test','dashboard','capability_tab'))):
                    state="Restart pending"
        except Exception:
            state="Unknown"
            online=False
        orb.set_color(PALETTE["danger"] if disc else PALETTE["success"])
        status_var.set(f"Status: {'EMERGENCY DISCONNECTED' if disc else state}   •   Control: {'REALTIME' if rt else 'STRICT'}")
        url_var.set(_read_live_mcp_url() if online and not disc else "Offline")

        rt_btn.config(text="Realtime: ON" if rt else "Realtime: OFF", fg=PALETTE["success"] if rt else PALETTE["muted"])

        disc_btn.config(text="Reconnect" if disc else "Emergency Disconnect", fg="#09090b" if disc else "#ffffff")
        disc_btn._base_bg = PALETTE["warn"] if disc else PALETTE["danger"]  # type: ignore[attr-defined]
        disc_btn._hover_bg = PALETTE["warn_hover"] if disc else PALETTE["danger_hover"]  # type: ignore[attr-defined]
        disc_btn.config(bg=disc_btn._base_bg)  # type: ignore[attr-defined]

        root.after(2000, refresh_live)

    refresh_live()
    fade_in(root)
    root.mainloop()


if __name__ == "__main__":
    main()
