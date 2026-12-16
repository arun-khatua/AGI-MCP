"""Shared animated Dark & White UI primitives for AGI MCP Tkinter windows."""

from __future__ import annotations

import math
import tkinter as tk
from typing import Callable

PALETTE = {
    "bg": "#09090b",
    "card": "#111114",
    "card_alt": "#18181c",
    "border": "#27272d",
    "text": "#ffffff",
    "muted": "#a1a1aa",
    "accent": "#ffffff",
    "accent_hover": "#d4d4d8",
    "success": "#22c55e",
    "success_hover": "#16a34a",
    "warn": "#e4e4e7",
    "warn_hover": "#a1a1aa",
    "danger": "#ef4444",
    "danger_hover": "#dc2626",
}


def fade_in(win: tk.Tk | tk.Toplevel, target_alpha: float = 0.98, step: float = 0.09, delay_ms: int = 16) -> None:
    """Smoothly fade a Tkinter window in."""
    try:
        win.attributes("-alpha", 0.0)
    except tk.TclError:
        return

    def _tick(cur: float = 0.0) -> None:
        nxt = min(target_alpha, cur + step)
        try:
            win.attributes("-alpha", nxt)
        except tk.TclError:
            return
        if nxt < target_alpha:
            win.after(delay_ms, _tick, nxt)

    win.after(10, _tick, 0.0)


def _lerp_hex(c1: str, c2: str, t: float) -> str:
    t = max(0.0, min(1.0, t))
    r1, g1, b1 = int(c1[1:3], 16), int(c1[3:5], 16), int(c1[5:7], 16)
    r2, g2, b2 = int(c2[1:3], 16), int(c2[3:5], 16), int(c2[5:7], 16)
    r = int(r1 + (r2 - r1) * t)
    g = int(g1 + (g2 - g1) * t)
    b = int(b1 + (b2 - b1) * t)
    return f"#{r:02x}{g:02x}{b:02x}"


def make_animated_button(
    parent: tk.Misc,
    text: str,
    command: Callable[[], None],
    bg: str = PALETTE["accent"],
    hover_bg: str = PALETTE["accent_hover"],
    fg: str = "#09090b",
    font: tuple = ("Sans", 10, "bold"),
    padx: int = 14,
    pady: int = 7,
) -> tk.Button:
    """Create a flat modern button with smooth hover color transition."""
    btn = tk.Button(
        parent,
        text=text,
        command=command,
        bg=bg,
        fg=fg,
        activebackground=hover_bg,
        activeforeground=fg,
        relief="flat",
        bd=0,
        highlightthickness=0,
        cursor="hand2",
        font=font,
        padx=padx,
        pady=pady,
    )
    btn._base_bg = bg  # type: ignore[attr-defined]
    btn._hover_bg = hover_bg  # type: ignore[attr-defined]
    btn._anim_t = 0.0  # type: ignore[attr-defined]
    btn._anim_job = None  # type: ignore[attr-defined]

    def _animate(target_t: float) -> None:
        if btn._anim_job is not None:  # type: ignore[attr-defined]
            try:
                btn.after_cancel(btn._anim_job)  # type: ignore[attr-defined]
            except Exception:
                pass
        cur = btn._anim_t  # type: ignore[attr-defined]
        diff = target_t - cur
        if abs(diff) < 0.12:
            btn._anim_t = target_t  # type: ignore[attr-defined]
            btn.config(bg=_lerp_hex(btn._base_bg, btn._hover_bg, target_t))  # type: ignore[attr-defined]
            return
        nxt = cur + (0.25 if diff > 0 else -0.25)
        btn._anim_t = nxt  # type: ignore[attr-defined]
        btn.config(bg=_lerp_hex(btn._base_bg, btn._hover_bg, nxt))  # type: ignore[attr-defined]
        btn._anim_job = btn.after(18, _animate, target_t)  # type: ignore[attr-defined]

    btn.bind("<Enter>", lambda _e: _animate(1.0))
    btn.bind("<Leave>", lambda _e: _animate(0.0))
    return btn


class PulseOrb(tk.Canvas):
    """Smooth 33fps dual-ripple sonar pulse orb for Online/Status indicators."""

    def __init__(self, parent: tk.Misc, size: int = 28, color: str = PALETTE["success"], bg: str = PALETTE["bg"]) -> None:
        super().__init__(parent, width=size, height=size, bg=bg, highlightthickness=0)
        self._size = size
        self._color = color
        self._t1 = 0.0
        self._t2 = 0.5
        self._ring1 = self.create_oval(2, 2, size - 2, size - 2, outline=color, width=1.6)
        self._ring2 = self.create_oval(2, 2, size - 2, size - 2, outline=color, width=1.2)
        c = size / 2.0
        self._dot = self.create_oval(c - 4.2, c - 4.2, c + 4.2, c + 4.2, fill=color, outline="")
        self._tick()

    def set_color(self, color: str) -> None:
        self._color = color
        self.itemconfig(self._dot, fill=color)

    def _update_ring(self, ring_id: int, prog: float) -> None:
        # Smooth ease-out expansion from center to edge while fading to background
        eased = 1.0 - (1.0 - prog) ** 2
        c = self._size / 2.0
        max_r = (self._size / 2.0) - 2.0
        r = 3.5 + eased * (max_r - 3.5)
        self.coords(ring_id, c - r, c - r, c + r, c + r)
        alpha = max(0.0, 1.0 - prog)
        self.itemconfig(ring_id, outline=_lerp_hex(self["bg"], self._color, alpha * 0.9))

    def _tick(self) -> None:
        self._t1 = (self._t1 + 0.022) % 1.0
        self._t2 = (self._t2 + 0.022) % 1.0
        self._update_ring(self._ring1, self._t1)
        self._update_ring(self._ring2, self._t2)
        # Subtle core breathing
        breath = 0.78 + 0.22 * math.sin(self._t1 * 2 * math.pi)
        self.itemconfig(self._dot, fill=_lerp_hex(self["bg"], self._color, breath))
        self.after(30, self._tick)


def bind_glass_hover(widget: tk.Widget, normal_border: str = PALETTE["border"], hover_border: str = PALETTE["accent"]) -> None:
    """Animate card border glow on pointer hover."""
    widget._hb_t = 0.0  # type: ignore[attr-defined]
    widget._hb_job = None  # type: ignore[attr-defined]

    def _anim(target: float) -> None:
        if widget._hb_job is not None:  # type: ignore[attr-defined]
            try:
                widget.after_cancel(widget._hb_job)  # type: ignore[attr-defined]
            except Exception:
                pass
        cur = widget._hb_t  # type: ignore[attr-defined]
        if abs(target - cur) < 0.15:
            widget._hb_t = target  # type: ignore[attr-defined]
            widget.config(highlightbackground=_lerp_hex(normal_border, hover_border, target))
            return
        nxt = cur + (0.25 if target > cur else -0.25)
        widget._hb_t = nxt  # type: ignore[attr-defined]
        widget.config(highlightbackground=_lerp_hex(normal_border, hover_border, nxt))
        widget._hb_job = widget.after(18, _anim, target)  # type: ignore[attr-defined]

    widget.bind("<Enter>", lambda _e: _anim(1.0), add="+")
    widget.bind("<Leave>", lambda _e: _anim(0.0), add="+")


class GlassScrollFrame(tk.Frame):
    """Responsive scrollable container with Linux X11 mousewheel + scrollbar support."""

    def __init__(self, parent: tk.Misc, bg: str = PALETTE["card"]) -> None:
        super().__init__(parent, bg=bg)
        self.canvas = tk.Canvas(self, bg=bg, highlightthickness=0, bd=0)
        self.scrollbar = tk.Scrollbar(
            self,
            orient="vertical",
            command=self.canvas.yview,
            bg=PALETTE["card_alt"],
            troughcolor=PALETTE["bg"],
            activebackground=PALETTE["accent"],
            highlightthickness=0,
            bd=0,
            width=10,
        )
        self.inner = tk.Frame(self.canvas, bg=bg)
        self._win_id = self.canvas.create_window((0, 0), window=self.inner, anchor="nw")

        self.canvas.configure(yscrollcommand=self.scrollbar.set)
        self.canvas.pack(side="left", fill="both", expand=True)
        self.scrollbar.pack(side="right", fill="y", padx=(2, 0))

        self.inner.bind("<Configure>", self._on_inner_configure)
        self.canvas.bind("<Configure>", self._on_canvas_configure)
        self._bind_wheel(self.canvas)
        self._bind_wheel(self.inner)

    def _on_inner_configure(self, _e=None) -> None:
        self.canvas.configure(scrollregion=self.canvas.bbox("all"))

    def _on_canvas_configure(self, event) -> None:
        self.canvas.itemconfig(self._win_id, width=event.width)

    def _on_wheel(self, delta: int) -> None:
        if self.inner.winfo_height() > self.canvas.winfo_height():
            self.canvas.yview_scroll(delta, "units")

    def _bind_wheel(self, widget: tk.Widget) -> None:
        widget.bind("<Button-4>", lambda _e: self._on_wheel(-2), add="+")
        widget.bind("<Button-5>", lambda _e: self._on_wheel(2), add="+")
        widget.bind("<MouseWheel>", lambda e: self._on_wheel(-1 if e.delta > 0 else 1), add="+")

    def bind_children_wheel(self, widget: tk.Widget) -> None:
        """Recursively bind mousewheel events to child widgets inside inner."""
        self._bind_wheel(widget)
        for child in widget.winfo_children():
            self.bind_children_wheel(child)


def load_app_logo(win: tk.Tk | tk.Toplevel, size: int = 32):
    """Set window iconphoto from bridge/logo.png and return a PhotoImage resized to `size`."""
    from pathlib import Path
    logo_path = Path(__file__).resolve().parent / "logo.png"
    if not logo_path.exists():
        return None
    try:
        from PIL import Image, ImageTk
        full_img = Image.open(logo_path)
        icon_photo = ImageTk.PhotoImage(full_img.resize((64, 64), Image.Resampling.LANCZOS))
        win.iconphoto(True, icon_photo)
        win._icon_photo_ref = icon_photo  # type: ignore[attr-defined]
        hdr_photo = ImageTk.PhotoImage(full_img.resize((size, size), Image.Resampling.LANCZOS))
        return hdr_photo
    except Exception:
        try:
            photo = tk.PhotoImage(file=str(logo_path))
            win.iconphoto(True, photo)
            win._icon_photo_ref = photo  # type: ignore[attr-defined]
            return photo
        except Exception:
            return None
