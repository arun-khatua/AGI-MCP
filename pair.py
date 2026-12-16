"""Animated Pair & Control desktop widget for AGI MCP."""

from __future__ import annotations

import json
import subprocess as sp
import tkinter as tk
from pathlib import Path

from security import clear_disconnect, is_disconnected, is_realtime_mode, set_realtime_mode, trigger_emergency_disconnect
from ui_theme import PALETTE, PulseOrb, bind_glass_hover, fade_in, load_app_logo, make_animated_button

base = Path(__file__).resolve().parent

w = tk.Tk()
w.title("AGI MCP • Control")
w.geometry("360x420+18+65")
w.attributes("-topmost", True)
w.configure(bg=PALETTE["bg"])
w.resizable(False, False)

# Header with logo + pulsing status orb
hdr = tk.Frame(w, bg=PALETTE["bg"])
hdr.pack(fill="x", padx=14, pady=(12, 6))

_logo_img = load_app_logo(w, size=30)
if _logo_img:
    tk.Label(hdr, image=_logo_img, bg=PALETTE["bg"]).pack(side="left", padx=(0, 8))

orb = PulseOrb(hdr, size=28, color=PALETTE["danger"] if is_disconnected() else PALETTE["success"], bg=PALETTE["bg"])
orb.pack(side="left", padx=(0, 8))

title_col = tk.Frame(hdr, bg=PALETTE["bg"])
title_col.pack(side="left", fill="x", expand=True)
tk.Label(title_col, text="AGI MCP", fg=PALETTE["text"], bg=PALETTE["bg"], font=("Sans", 11, "bold"), anchor="w").pack(fill="x")
status_lbl = tk.Label(
    title_col,
    text="EMERGENCY DISCONNECTED" if is_disconnected() else "Online • Ready to Pair",
    fg=PALETTE["danger"] if is_disconnected() else PALETTE["success"],
    bg=PALETTE["bg"],
    font=("Sans", 9, "bold"),
    anchor="w",
)
status_lbl.pack(fill="x")

# Origin card
card = tk.Frame(w, bg=PALETTE["card"], highlightbackground=PALETTE["border"], highlightthickness=1)
card.pack(fill="x", padx=14, pady=(2, 6))
bind_glass_hover(card)
tk.Label(card, text="MCP SERVER URL", fg=PALETTE["muted"], bg=PALETTE["card"], font=("Sans", 8, "bold"), anchor="w").pack(fill="x", padx=10, pady=(6, 0))
origin_txt = ((base / "origin").read_text(encoding="utf-8").strip() + "/mcp") if (base / "origin").exists() else "Starting tunnel..."
origin_lbl = tk.Label(card, text=origin_txt, fg=PALETTE["accent"], bg=PALETTE["card"], font=("Monospace", 8), wraplength=320, justify="left", anchor="w")
origin_lbl.pack(fill="x", padx=10, pady=(2, 6))

# OAuth Client ID & Secret card
oauth_card = tk.Frame(w, bg=PALETTE["card"], highlightbackground=PALETTE["border"], highlightthickness=1)
oauth_card.pack(fill="x", padx=14, pady=(0, 8))
bind_glass_hover(oauth_card)
tk.Label(oauth_card, text="OAUTH CREDENTIALS (GEMINI / OAUTH2)", fg=PALETTE["muted"], bg=PALETTE["card"], font=("Sans", 8, "bold"), anchor="w").pack(fill="x", padx=10, pady=(6, 2))


def _read_oauth() -> tuple[str, str]:
    f = base / "oauth-secret.json"
    if not f.exists():
        return ("Pending...", "")
    try:
        d = json.loads(f.read_text(encoding="utf-8"))
        return (d.get("client_id", ""), d.get("client_secret", ""))
    except Exception:
        return ("Unavailable", "")


def _copy_val(val: str, btn_ref: tk.Button, orig_txt: str) -> None:
    if not val:
        return
    w.clipboard_clear()
    w.clipboard_append(val)
    btn_ref.config(text="Copied!")
    w.after(2000, lambda: btn_ref.config(text=orig_txt))


cid_val, csec_val = _read_oauth()

id_row = tk.Frame(oauth_card, bg=PALETTE["card"])
id_row.pack(fill="x", padx=10, pady=2)
cid_lbl = tk.Label(id_row, text=f"ID: {cid_val}", fg=PALETTE["text"], bg=PALETTE["card"], font=("Monospace", 8), anchor="w")
cid_lbl.pack(side="left", fill="x", expand=True)
copy_id_btn = make_animated_button(
    id_row,
    "Copy ID",
    lambda: _copy_val(_read_oauth()[0], copy_id_btn, "Copy ID"),
    bg=PALETTE["card_alt"],
    hover_bg=PALETTE["border"],
    fg=PALETTE["text"],
    font=("Sans", 8, "bold"),
    padx=8,
    pady=2,
)
copy_id_btn.pack(side="right")

sec_row = tk.Frame(oauth_card, bg=PALETTE["card"])
sec_row.pack(fill="x", padx=10, pady=(2, 6))
masked_sec = ("•" * 18) if csec_val else "Pending..."
csec_lbl = tk.Label(sec_row, text=f"Secret: {masked_sec}", fg=PALETTE["muted"], bg=PALETTE["card"], font=("Monospace", 8), anchor="w")
csec_lbl.pack(side="left", fill="x", expand=True)
copy_sec_btn = make_animated_button(
    sec_row,
    "Copy Secret",
    lambda: _copy_val(_read_oauth()[1], copy_sec_btn, "Copy Secret"),
    bg=PALETTE["card_alt"],
    hover_bg=PALETTE["border"],
    fg=PALETTE["text"],
    font=("Sans", 8, "bold"),
    padx=8,
    pady=2,
)
copy_sec_btn.pack(side="right")

# Clipboard countdown bar
bar_canvas = tk.Canvas(w, height=4, bg=PALETTE["card"], highlightthickness=0)
bar_canvas.pack(fill="x", padx=14, pady=(0, 6))
bar_rect = bar_canvas.create_rectangle(0, 0, 0, 4, fill=PALETTE["accent"], outline="")
_copy_job = [None]


def copy() -> None:
    v = (base / "pin").read_text(encoding="utf-8")
    w.clipboard_clear()
    w.clipboard_append(v)
    copy_btn.config(text="Copied! (30s)")

    if _copy_job[0] is not None:
        w.after_cancel(_copy_job[0])

    steps = 150

    def tick(rem: int = steps) -> None:
        width = bar_canvas.winfo_width() or 330
        bar_canvas.coords(bar_rect, 0, 0, int(width * (rem / steps)), 4)
        if rem <= 0:
            try:
                if w.clipboard_get() == v:
                    w.clipboard_clear()
            except tk.TclError:
                pass
            copy_btn.config(text="Copy Pairing Code")
            bar_canvas.coords(bar_rect, 0, 0, 0, 4)
            return
        if rem % 5 == 0:
            copy_btn.config(text=f"Copied! ({rem // 5}s)")
        _copy_job[0] = w.after(200, tick, rem - 1)

    tick()


copy_btn = make_animated_button(w, "Copy Pairing Code", copy, bg=PALETTE["accent"], hover_bg=PALETTE["accent_hover"], fg="#09090b")
copy_btn.pack(fill="x", padx=14, pady=3)


def sync_ui_state() -> None:
    disc = is_disconnected()
    if disc:
        orb.set_color(PALETTE["danger"])
        status_lbl.config(text="EMERGENCY DISCONNECTED", fg=PALETTE["danger"])
        disc_btn.config(text="Reconnect MCP", fg="#09090b")
        disc_btn._base_bg = PALETTE["warn"]  # type: ignore[attr-defined]
        disc_btn._hover_bg = PALETTE["warn_hover"]  # type: ignore[attr-defined]
        disc_btn.config(bg=PALETTE["warn"])
    else:
        orb.set_color(PALETTE["success"])
        status_lbl.config(text="Online • Ready to Pair", fg=PALETTE["success"])
        disc_btn.config(text="Emergency Disconnect", fg="#ffffff")
        disc_btn._base_bg = PALETTE["danger"]  # type: ignore[attr-defined]
        disc_btn._hover_bg = PALETTE["danger_hover"]  # type: ignore[attr-defined]
        disc_btn.config(bg=PALETTE["danger"])
    if (base / "origin").exists():
        origin_lbl.config(text=(base / "origin").read_text(encoding="utf-8").strip() + "/mcp")
    cid_now, csec_now = _read_oauth()
    cid_lbl.config(text=f"ID: {cid_now}")
    csec_lbl.config(text=f"Secret: {('•' * 18) if csec_now else 'Pending...'}")
    w.after(2000, sync_ui_state)


def toggle_disconnect() -> None:
    if is_disconnected():
        clear_disconnect()
    else:
        trigger_emergency_disconnect("Triggered from Pair & Control UI")
    sync_ui_state()


disc_btn = make_animated_button(
    w,
    "Reconnect MCP" if is_disconnected() else "Emergency Disconnect",
    toggle_disconnect,
    bg=PALETTE["warn"] if is_disconnected() else PALETTE["danger"],
    hover_bg=PALETTE["warn_hover"] if is_disconnected() else PALETTE["danger_hover"],
    fg="#09090b" if is_disconnected() else "#ffffff",
)
disc_btn.pack(fill="x", padx=14, pady=3)

row = tk.Frame(w, bg=PALETTE["bg"])
row.pack(fill="x", padx=14, pady=(4, 10))
rt_btn = make_animated_button(
    row,
    "Realtime: ON" if is_realtime_mode() else "Realtime: OFF",
    lambda: (
        set_realtime_mode(not is_realtime_mode()),
        rt_btn.config(text="Realtime: ON" if is_realtime_mode() else "Realtime: OFF", fg=PALETTE["success"] if is_realtime_mode() else PALETTE["muted"]),
    ),
    bg=PALETTE["card_alt"],
    hover_bg=PALETTE["border"],
    fg=PALETTE["success"] if is_realtime_mode() else PALETTE["muted"],
    font=("Sans", 9, "bold"),
    pady=5,
)
rt_btn.pack(side="left", fill="x", expand=True, padx=(0, 3))
make_animated_button(
    row,
    "Dashboard",
    lambda: sp.Popen(["/usr/bin/python3", str(base / "dashboard.py")]),
    bg=PALETTE["card_alt"],
    hover_bg=PALETTE["border"],
    fg=PALETTE["text"],
    font=("Sans", 9, "bold"),
    pady=5,
).pack(side="left", fill="x", expand=True, padx=3)
make_animated_button(
    row,
    "Minimize",
    w.iconify,
    bg=PALETTE["card"],
    hover_bg=PALETTE["border"],
    fg=PALETTE["muted"],
    font=("Sans", 9),
    pady=5,
).pack(side="right", fill="x", expand=True, padx=(3, 0))

w.after(2000, sync_ui_state)
fade_in(w)
w.mainloop()
