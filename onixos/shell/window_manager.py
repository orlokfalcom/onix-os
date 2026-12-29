"""WindowManager - gerenciador de janelas visual estilo Windows 11 / KDE Plasma (stdlib tkinter).

Recursos visuais e funcionais:
- Sombras reais (drop shadow) e faixa luminosa superior de foco por aplicativo
- Aero/Edge Snap com Ghost Preview ao arrastar para bordas esquerda/direita/topo + Alt+Setas
- 4 Areas de Trabalho Virtuais (Workspaces 1..4) com alternancia Ctrl+1..4
- Botoes de barra de tarefas estilo Windows 11 com barra indicadora inferior de foco
- Menu de contexto na barra de titulo e 4 paletas de tema desktop (cyber, emerald, amber, nord)
- WindowLayoutEngine puro (headless-safe) para testes unitarios
"""

import sys


def _resize_cursor() -> str:
    return "size_nw_se" if sys.platform.startswith("win") else "bottom_right_corner"


DESKTOP_THEMES = {
    "win10": {
        "name": "Windows 10 Fluent",
        "desktop": "#081426",
        "desktop_top": "#0E2340",
        "desktop_bottom": "#040B16",
        "desktop_grid": "#173459",
        "shadow": "#02050B",
        "surface": "#181C24",
        "taskbar": "#10141B",
        "win_bg": "#141820",
        "title_active": "#1D222C",
        "title_inactive": "#151921",
        "border_active": "#0078D7",
        "border_inactive": "#2C3340",
        "card": "#202632",
        "hover": "#2D3545",
        "cyan": "#29A3FF",
        "violet": "#A78BFA",
        "emerald": "#2DD4BF",
        "amber": "#FBBF24",
        "crimson": "#E81123",
        "text": "#F8FAFC",
        "muted": "#9AA7BA",
    },
    "kali": {
        "name": "Kali Dragon Dark",
        "desktop": "#0B0F17",
        "desktop_top": "#101B2E",
        "desktop_bottom": "#06090F",
        "desktop_grid": "#182947",
        "shadow": "#020408",
        "surface": "#131926",
        "taskbar": "#0D121C",
        "win_bg": "#111722",
        "title_active": "#192438",
        "title_inactive": "#111723",
        "border_active": "#367BF0",
        "border_inactive": "#24324A",
        "card": "#1A2334",
        "hover": "#25344E",
        "cyan": "#00E5FF",
        "violet": "#367BF0",
        "emerald": "#00E676",
        "amber": "#FFC400",
        "crimson": "#FF3366",
        "text": "#ECF2FF",
        "muted": "#8DA0C0",
    },
    "aether": {
        "name": "Aether Concept",
        "desktop": "#05070E",
        "desktop_top": "#0D1528",
        "desktop_bottom": "#03040A",
        "desktop_grid": "#182744",
        "shadow": "#010205",
        "surface": "#0C111E",
        "taskbar": "#080C17",
        "win_bg": "#0D1322",
        "title_active": "#141D33",
        "title_inactive": "#0B101D",
        "border_active": "#38BDF8",
        "border_inactive": "#1E2B45",
        "card": "#131C30",
        "hover": "#1E2C4A",
        "cyan": "#38BDF8",
        "violet": "#C084FC",
        "emerald": "#2DD4BF",
        "amber": "#FBBF24",
        "crimson": "#FB7185",
        "text": "#F8FAFC",
        "muted": "#8B9EC0",
    },
    "titanium": {
        "name": "Titanium Neo",
        "desktop": "#0D0F14",
        "desktop_top": "#171B24",
        "desktop_bottom": "#090B0F",
        "desktop_grid": "#262C3A",
        "shadow": "#040507",
        "surface": "#14171F",
        "taskbar": "#10131A",
        "win_bg": "#161A23",
        "title_active": "#1F2533",
        "title_inactive": "#141820",
        "border_active": "#60A5FA",
        "border_inactive": "#2A3142",
        "card": "#1D222E",
        "hover": "#2A3244",
        "cyan": "#60A5FA",
        "violet": "#A78BFA",
        "emerald": "#34D399",
        "amber": "#F59E0B",
        "crimson": "#F87171",
        "text": "#F8FAFC",
        "muted": "#9CA3AF",
    },
    "cyber": {
        "name": "Obsidian Cyber",
        "desktop": "#060A14",
        "desktop_top": "#0A1224",
        "desktop_bottom": "#04070E",
        "desktop_grid": "#0E1A30",
        "shadow": "#020409",
        "surface": "#0E1729",
        "taskbar": "#09101E",
        "win_bg": "#101827",
        "title_active": "#1A263C",
        "title_inactive": "#0E1626",
        "border_active": "#22D3EE",
        "border_inactive": "#223047",
        "card": "#162136",
        "hover": "#233452",
        "cyan": "#22D3EE",
        "violet": "#A78BFA",
        "emerald": "#34D399",
        "amber": "#FBBF24",
        "crimson": "#F87171",
        "text": "#F1F5F9",
        "muted": "#94A3B8",
    },
    "emerald": {
        "name": "Emerald Matrix",
        "desktop": "#040D0A",
        "desktop_top": "#081C15",
        "desktop_bottom": "#030806",
        "desktop_grid": "#0C241B",
        "shadow": "#010504",
        "surface": "#0A1914",
        "taskbar": "#06110D",
        "win_bg": "#0C1E18",
        "title_active": "#123228",
        "title_inactive": "#0A1914",
        "border_active": "#10B981",
        "border_inactive": "#1B3B30",
        "card": "#102820",
        "hover": "#193E31",
        "cyan": "#34D399",
        "violet": "#6EE7B7",
        "emerald": "#10B981",
        "amber": "#FBBF24",
        "crimson": "#F87171",
        "text": "#ECFDF5",
        "muted": "#86B5A4",
    },
    "amber": {
        "name": "Amber Carbon",
        "desktop": "#0E0B07",
        "desktop_top": "#1C150C",
        "desktop_bottom": "#080604",
        "desktop_grid": "#211A10",
        "shadow": "#050402",
        "surface": "#17120C",
        "taskbar": "#110D08",
        "win_bg": "#1B160F",
        "title_active": "#2D2418",
        "title_inactive": "#17120C",
        "border_active": "#F59E0B",
        "border_inactive": "#3C3021",
        "card": "#261E14",
        "hover": "#3A2D1E",
        "cyan": "#FBBF24",
        "violet": "#FDBA74",
        "emerald": "#34D399",
        "amber": "#F59E0B",
        "crimson": "#F87171",
        "text": "#FEF3C7",
        "muted": "#B8A58D",
    },
    "nord": {
        "name": "Nordic Slate",
        "desktop": "#1C222D",
        "desktop_top": "#252E3E",
        "desktop_bottom": "#151A23",
        "desktop_grid": "#2A3446",
        "shadow": "#10141C",
        "surface": "#232A38",
        "taskbar": "#191F2A",
        "win_bg": "#283040",
        "title_active": "#344055",
        "title_inactive": "#232A38",
        "border_active": "#88C0D0",
        "border_inactive": "#3E4C63",
        "card": "#303A4D",
        "hover": "#3D4B63",
        "cyan": "#88C0D0",
        "violet": "#B48EAD",
        "emerald": "#A3BE8C",
        "amber": "#EBCB8B",
        "crimson": "#BF616A",
        "text": "#ECEFF4",
        "muted": "#9AA7BA",
    },
    "contrast": {
        "name": "WCAG Alto Contraste",
        "desktop": "#000000",
        "desktop_top": "#000000",
        "desktop_bottom": "#000000",
        "desktop_grid": "#333333",
        "shadow": "#000000",
        "surface": "#0A0A0A",
        "taskbar": "#000000",
        "win_bg": "#000000",
        "title_active": "#141414",
        "title_inactive": "#080808",
        "border_active": "#00FFFF",
        "border_inactive": "#808080",
        "card": "#121212",
        "hover": "#262626",
        "cyan": "#00FFFF",
        "violet": "#FF80FF",
        "emerald": "#00FF66",
        "amber": "#FFFF00",
        "crimson": "#FF4D4D",
        "text": "#FFFFFF",
        "muted": "#E0E0E0",
    },
}

PALETTE = dict(DESKTOP_THEMES["win10"])

DOMAIN_BORDER_KEYS = {
    "work": "cyan",
    "vault": "emerald",
    "untrusted": "crimson",
    "soc": "violet",
    "gaming": "amber",
}

APP_ACCENT_KEYS = {
    "TERM": "cyan",
    "ARQ": "amber",
    "OFF": "cyan",
    "MON": "emerald",
    "SEC": "violet",
    "KALI": "cyan",
    "BRAIN": "violet",
    "PKG": "emerald",
    "EDIT": "amber",
    "CFG": "violet",
    "HELP": "emerald",
}


class WindowLayoutEngine:
    """Logica pura de posicionamento, snap, cascata, tile e limites (headless-safe)."""

    def __init__(self, min_w: int = 380, min_h: int = 240):
        self.min_w = min_w
        self.min_h = min_h

    def clamp_geometry(self, x: int, y: int, w: int, h: int, area_w: int, area_h: int) -> tuple:
        aw = max(self.min_w, int(area_w))
        ah = max(self.min_h, int(area_h))
        nw = max(self.min_w, min(int(w), aw))
        nh = max(self.min_h, min(int(h), ah))
        nx = max(0, min(int(x), max(0, aw - 120)))
        ny = max(0, min(int(y), max(0, ah - 36)))
        return nx, ny, nw, nh

    def snap_left(self, area_w: int, area_h: int) -> tuple:
        aw = max(self.min_w, int(area_w))
        ah = max(self.min_h, int(area_h))
        return 0, 0, max(self.min_w, aw // 2), ah

    def snap_right(self, area_w: int, area_h: int) -> tuple:
        aw = max(self.min_w, int(area_w))
        ah = max(self.min_h, int(area_h))
        half = aw // 2
        return half, 0, max(self.min_w, aw - half), ah

    def cascade(self, count: int, area_w: int, area_h: int) -> list:
        if count <= 0:
            return []
        aw = max(self.min_w, int(area_w))
        ah = max(self.min_h, int(area_h))
        base_w = max(self.min_w, min(800, int(aw * 0.68)))
        base_h = max(self.min_h, min(540, int(ah * 0.72)))
        step = 32
        rects = []
        for idx in range(count):
            offset = (idx % 8) * step
            rects.append(self.clamp_geometry(24 + offset, 18 + offset, base_w, base_h, aw, ah))
        return rects

    def tile(self, count: int, area_w: int, area_h: int) -> list:
        if count <= 0:
            return []
        aw = max(self.min_w, int(area_w))
        ah = max(self.min_h, int(area_h))
        pad = 6
        if count == 1:
            return [(pad, pad, max(self.min_w, aw - 2 * pad), max(self.min_h, ah - 2 * pad))]
        cols = 2 if count <= 4 else 3
        rows = (count + cols - 1) // cols
        cell_w = max(self.min_w, (aw - pad * (cols + 1)) // cols)
        cell_h = max(self.min_h, (ah - pad * (rows + 1)) // rows)
        rects = []
        for idx in range(count):
            r = idx // cols
            c = idx % cols
            x = pad + c * (cell_w + pad)
            y = pad + r * (cell_h + pad)
            rects.append((x, y, cell_w, cell_h))
        return rects


class DesktopWindow:
    """Janela gerenciada estilo Windows 11 / KDE com sombra, faixa luminosa e Snap Preview."""

    SHADOW_OFFSET = 10

    def __init__(
        self,
        wm,
        win_id: str,
        title: str,
        icon_tag: str,
        x: int,
        y: int,
        w: int,
        h: int,
        workspace_idx: int = 1,
    ):
        import tkinter as tk

        self.wm = wm
        self.win_id = win_id
        self.title = title
        self.icon_tag = icon_tag
        self.workspace_idx = int(workspace_idx)
        self.x = x
        self.y = y
        self.w = w
        self.h = h
        self.minimized = False
        self.maximized = False
        self.snapped = ""
        self._restore_geom = (x, y, w, h)
        self._drag_origin = (0, 0, 0, 0)
        self._resize_origin = (0, 0, 0, 0)
        self._closed = False
        self._active = True
        self._on_close_callbacks = []

        p = wm.palette
        accent = self._accent_color()

        # Sombra projetada atras da janela
        self.shadow = tk.Frame(wm.workspace, bg=p["shadow"], bd=0, highlightthickness=0)

        self.frame = tk.Frame(
            wm.workspace,
            bg=p["win_bg"],
            highlightthickness=1,
            highlightbackground=accent,
            bd=0,
        )

        # Faixa luminosa superior (2px) indicando foco e cor do app
        self.accent_bar = tk.Frame(self.frame, bg=accent, height=2)
        self.accent_bar.pack(fill=tk.X, side=tk.TOP)

        # Barra de titulo refinada estilo Concept OS (38px)
        self.titlebar = tk.Frame(self.frame, bg=p["title_active"], height=38)
        self.titlebar.pack(fill=tk.X, side=tk.TOP)
        self.titlebar.pack_propagate(False)

        self.badge_lbl = tk.Label(
            self.titlebar,
            text=icon_tag,
            bg=p["card"],
            fg=accent,
            font=("Consolas", 8, "bold"),
            padx=7,
            pady=2,
            highlightthickness=1,
            highlightbackground=accent,
        )
        self.badge_lbl.pack(side=tk.LEFT, padx=(10, 8), pady=6)

        self.title_lbl = tk.Label(
            self.titlebar,
            text=title,
            bg=p["title_active"],
            fg=p["text"],
            font=("Segoe UI", 9, "bold"),
            anchor="w",
        )
        self.title_lbl.pack(side=tk.LEFT, fill=tk.X, expand=True)

        btn_cfg = {
            "relief": tk.FLAT,
            "font": ("Consolas", 9, "bold"),
            "width": 4,
            "cursor": "hand2",
            "bd": 0,
        }
        self.close_btn = tk.Button(
            self.titlebar,
            text="X",
            bg=p["title_active"],
            fg=p["text"],
            activebackground=p["crimson"],
            activeforeground="#070B14",
            command=self.close,
            **btn_cfg,
        )
        self.close_btn.pack(side=tk.RIGHT, fill=tk.Y)

        self.max_btn = tk.Button(
            self.titlebar,
            text="[]",
            bg=p["title_active"],
            fg=p["text"],
            activebackground=p["hover"],
            activeforeground=p["cyan"],
            command=self.toggle_maximize,
            **btn_cfg,
        )
        self.max_btn.pack(side=tk.RIGHT, fill=tk.Y)

        self.min_btn = tk.Button(
            self.titlebar,
            text="_",
            bg=p["title_active"],
            fg=p["text"],
            activebackground=p["hover"],
            activeforeground=p["cyan"],
            command=self.minimize,
            **btn_cfg,
        )
        self.min_btn.pack(side=tk.RIGHT, fill=tk.Y)

        # Hover classico Windows 10 nos botoes de controle da janela (vermelho #E81123 no X)
        def _bind_ctrl_hover(btn, hover_bg, hover_fg):
            btn.bind("<Enter>", lambda _e, b=btn: b.configure(bg=hover_bg, fg=hover_fg))
            btn.bind(
                "<Leave>",
                lambda _e, b=btn: b.configure(
                    bg=self.wm.palette["title_active"] if self._active else self.wm.palette["title_inactive"],
                    fg=self.wm.palette["text"] if self._active else self.wm.palette["muted"],
                ),
            )

        _bind_ctrl_hover(self.min_btn, p["hover"], "#FFFFFF")
        _bind_ctrl_hover(self.max_btn, p["hover"], "#FFFFFF")
        _bind_ctrl_hover(self.close_btn, "#E81123", "#FFFFFF")

        self.content = tk.Frame(self.frame, bg=p["win_bg"])
        self.content.pack(fill=tk.BOTH, expand=True)

        self.statusbar = tk.Frame(self.frame, bg=p["surface"], height=21)
        self.statusbar.pack(fill=tk.X, side=tk.BOTTOM)
        self.statusbar.pack_propagate(False)

        self.status_lbl = tk.Label(
            self.statusbar,
            text="Area %d  |  Pronto" % self.workspace_idx,
            bg=p["surface"],
            fg=p["muted"],
            font=("Consolas", 8),
            anchor="w",
            padx=10,
        )
        self.status_lbl.pack(side=tk.LEFT, fill=tk.X, expand=True)

        self.grip = tk.Label(
            self.statusbar,
            text="///",
            bg=p["surface"],
            fg=accent,
            font=("Consolas", 8, "bold"),
            cursor=_resize_cursor(),
            padx=6,
        )
        self.grip.pack(side=tk.RIGHT)

        self._win_menu = tk.Menu(
            wm.root,
            tearoff=0,
            bg=p["surface"],
            fg=p["text"],
            activebackground=p["cyan"],
            activeforeground="#070B14",
        )
        self._win_menu.add_command(label="Restaurar", command=self.restore_normal)
        self._win_menu.add_command(label="Maximizar", command=self.maximize)
        self._win_menu.add_command(label="Encaixar a Esquerda (Alt+Esq)", command=self.snap_left)
        self._win_menu.add_command(label="Encaixar a Direita (Alt+Dir)", command=self.snap_right)
        self._win_menu.add_command(label="Minimizar", command=self.minimize)
        self._win_menu.add_separator()
        for ws_n in range(1, wm.num_workspaces + 1):
            self._win_menu.add_command(
                label="Mover para Area %d" % ws_n,
                command=lambda n=ws_n: wm.move_window_to_workspace(self.win_id, n),
            )
        self._win_menu.add_separator()
        self._win_menu.add_command(label="Fechar (Ctrl+W)", command=self.close)

        for widget in (self.titlebar, self.title_lbl, self.badge_lbl):
            widget.bind("<ButtonPress-1>", self._start_drag)
            widget.bind("<B1-Motion>", self._on_drag)
            widget.bind("<ButtonRelease-1>", self._end_drag)
            widget.bind("<Double-Button-1>", lambda _e: self.toggle_maximize())
            widget.bind("<Button-3>", self._show_win_menu)

        self.grip.bind("<ButtonPress-1>", self._start_resize)
        self.grip.bind("<B1-Motion>", self._on_resize)

        self.frame.bind("<Button-1>", lambda _e: self.focus(), add="+")
        self.content.bind("<Button-1>", lambda _e: self.focus(), add="+")

        self.apply_geometry(x, y, w, h)

    def _accent_color(self) -> str:
        dom = str(getattr(self.wm, "security_domain", "work") or "work").strip().lower()
        if dom in ("untrusted", "vault", "soc", "gaming"):
            dkey = DOMAIN_BORDER_KEYS.get(dom, "cyan")
            return self.wm.palette.get(dkey, self.wm.palette["cyan"])
        key = APP_ACCENT_KEYS.get(self.icon_tag, "cyan")
        return self.wm.palette.get(key, self.wm.palette["cyan"])

    def _show_win_menu(self, event) -> None:
        self.focus()
        try:
            self._win_menu.tk_popup(event.x_root, event.y_root)
        finally:
            self._win_menu.grab_release()

    def on_close(self, cb) -> None:
        self._on_close_callbacks.append(cb)

    def set_status(self, text: str) -> None:
        if not self._closed:
            self.status_lbl.configure(text="Area %d  |  %s" % (self.workspace_idx, text))

    def set_active_style(self, active: bool) -> None:
        if self._closed:
            return
        self._active = bool(active)
        p = self.wm.palette
        accent = self._accent_color()
        bg = p["title_active"] if active else p["title_inactive"]
        border = accent if active else p["border_inactive"]
        self.shadow.configure(bg=p["shadow"])
        self.frame.configure(highlightbackground=border, bg=p["win_bg"])
        self.accent_bar.configure(bg=accent if active else p["border_inactive"])
        self.titlebar.configure(bg=bg)
        self.badge_lbl.configure(
            bg=p["card"],
            fg=accent if active else p["muted"],
            highlightbackground=accent if active else p["border_inactive"],
        )
        self.title_lbl.configure(bg=bg, fg=p["text"] if active else p["muted"])
        self.statusbar.configure(bg=p["surface"])
        self.status_lbl.configure(bg=p["surface"], fg=p["muted"])
        self.grip.configure(bg=p["surface"], fg=accent if active else p["muted"])
        for btn in (self.min_btn, self.max_btn, self.close_btn):
            btn.configure(bg=bg, fg=p["text"] if active else p["muted"])

    def is_visible_in_current_workspace(self) -> bool:
        return (not self._closed) and (not self.minimized) and (self.workspace_idx == self.wm.current_workspace)

    def _lift_pair(self) -> None:
        if not self._closed:
            if not self.maximized and not self.snapped:
                self.shadow.lift()
            self.frame.lift()

    def _hide_pair(self) -> None:
        if not self._closed:
            self.shadow.place_forget()
            self.frame.place_forget()

    def apply_geometry(self, x: int, y: int, w: int, h: int) -> None:
        if self._closed:
            return
        aw, ah = self.wm.workspace_size()
        nx, ny, nw, nh = self.wm.layout.clamp_geometry(x, y, w, h, aw, ah)
        self.x, self.y, self.w, self.h = nx, ny, nw, nh
        if self.is_visible_in_current_workspace():
            so = self.SHADOW_OFFSET
            self.shadow.place(x=nx + so, y=ny + so, width=nw, height=nh)
            self.frame.place(x=nx, y=ny, width=nw, height=nh)

    def _detect_snap_zone(self, event) -> str:
        if not self.wm.edge_snap_enabled:
            return ""
        rel_x = event.x_root - self.wm.workspace.winfo_rootx()
        rel_y = event.y_root - self.wm.workspace.winfo_rooty()
        aw, _ = self.wm.workspace_size()
        if rel_y <= 8:
            return "top"
        if rel_x <= 18:
            return "left"
        if rel_x >= (aw - 18):
            return "right"
        return ""

    def _start_drag(self, event) -> None:
        self.focus()
        if self.maximized or self.snapped:
            rx, ry, rw, rh = self._restore_geom
            self.maximized = False
            self.snapped = ""
            self.max_btn.configure(text="[]")
            ws_x = event.x_root - self.wm.workspace.winfo_rootx()
            self.apply_geometry(max(0, ws_x - rw // 2), 6, rw, rh)
        self._drag_origin = (event.x_root, event.y_root, self.x, self.y)

    def _on_drag(self, event) -> None:
        x0, y0, wx, wy = self._drag_origin
        dx = event.x_root - x0
        dy = event.y_root - y0
        self.apply_geometry(wx + dx, wy + dy, self.w, self.h)
        zone = self._detect_snap_zone(event)
        if zone:
            self.wm.show_snap_preview(zone)
        else:
            self.wm.hide_snap_preview()

    def _end_drag(self, event) -> None:
        self.wm.hide_snap_preview()
        zone = self._detect_snap_zone(event)
        if zone == "top":
            self.maximize()
        elif zone == "left":
            self.snap_left()
        elif zone == "right":
            self.snap_right()

    def _start_resize(self, event) -> None:
        self.focus()
        if self.maximized:
            return
        self.snapped = ""
        self._resize_origin = (event.x_root, event.y_root, self.w, self.h)

    def _on_resize(self, event) -> None:
        if self.maximized:
            return
        x0, y0, ww, wh = self._resize_origin
        dw = event.x_root - x0
        dh = event.y_root - y0
        self.apply_geometry(self.x, self.y, ww + dw, wh + dh)

    def focus(self) -> None:
        if self._closed:
            return
        if self.workspace_idx != self.wm.current_workspace:
            self.wm.switch_workspace(self.workspace_idx)
        if self.minimized:
            self.restore()
        self._lift_pair()
        self.wm.set_focused(self.win_id)

    def minimize(self) -> None:
        if self._closed:
            return
        self.minimized = True
        self._hide_pair()
        self.wm.on_window_state_change(self.win_id)

    def restore(self) -> None:
        if self._closed:
            return
        self.minimized = False
        if self.workspace_idx == self.wm.current_workspace:
            self._place_current()
            self._lift_pair()
        self.wm.set_focused(self.win_id)

    def restore_normal(self) -> None:
        if self._closed:
            return
        self.minimized = False
        self.maximized = False
        self.snapped = ""
        self.max_btn.configure(text="[]")
        rx, ry, rw, rh = self._restore_geom
        self.apply_geometry(rx, ry, rw, rh)
        self.focus()

    def maximize(self) -> None:
        if self._closed:
            return
        if not self.maximized and not self.snapped:
            self._restore_geom = (self.x, self.y, self.w, self.h)
        self.minimized = False
        self.maximized = True
        self.snapped = ""
        self.max_btn.configure(text="o")
        self._place_current()
        self.focus()

    def snap_left(self) -> None:
        if self._closed:
            return
        if not self.maximized and not self.snapped:
            self._restore_geom = (self.x, self.y, self.w, self.h)
        self.minimized = False
        self.maximized = False
        self.snapped = "left"
        self.max_btn.configure(text="[]")
        aw, ah = self.wm.workspace_size()
        x, y, w, h = self.wm.layout.snap_left(aw, ah)
        self.x, self.y, self.w, self.h = x, y, w, h
        if self.is_visible_in_current_workspace():
            self.shadow.place_forget()
            self.frame.place(x=x, y=y, width=w, height=h)
            self.frame.lift()
        self.wm.set_focused(self.win_id)

    def snap_right(self) -> None:
        if self._closed:
            return
        if not self.maximized and not self.snapped:
            self._restore_geom = (self.x, self.y, self.w, self.h)
        self.minimized = False
        self.maximized = False
        self.snapped = "right"
        self.max_btn.configure(text="[]")
        aw, ah = self.wm.workspace_size()
        x, y, w, h = self.wm.layout.snap_right(aw, ah)
        self.x, self.y, self.w, self.h = x, y, w, h
        if self.is_visible_in_current_workspace():
            self.shadow.place_forget()
            self.frame.place(x=x, y=y, width=w, height=h)
            self.frame.lift()
        self.wm.set_focused(self.win_id)

    def _place_current(self) -> None:
        if not self.is_visible_in_current_workspace():
            self._hide_pair()
            return
        aw, ah = self.wm.workspace_size()
        if self.maximized:
            self.shadow.place_forget()
            self.frame.place(x=0, y=0, width=aw, height=ah)
        elif self.snapped == "left":
            self.shadow.place_forget()
            x, y, w, h = self.wm.layout.snap_left(aw, ah)
            self.frame.place(x=x, y=y, width=w, height=h)
        elif self.snapped == "right":
            self.shadow.place_forget()
            x, y, w, h = self.wm.layout.snap_right(aw, ah)
            self.frame.place(x=x, y=y, width=w, height=h)
        else:
            so = self.SHADOW_OFFSET
            self.shadow.place(x=self.x + so, y=self.y + so, width=self.w, height=self.h)
            self.frame.place(x=self.x, y=self.y, width=self.w, height=self.h)

    def toggle_maximize(self) -> None:
        if self._closed:
            return
        if not self.maximized:
            self.maximize()
        else:
            self.restore_normal()
        self.wm.on_window_state_change(self.win_id)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        for cb in self._on_close_callbacks:
            try:
                cb()
            except Exception:
                pass
        self.shadow.destroy()
        self.frame.destroy()
        self.wm.unregister_window(self.win_id)


class WindowManager:
    """Gerencia janelas, workspaces virtuais (1..4), Snap Preview, foco, temas e barra de tarefas."""

    def __init__(
        self,
        root,
        workspace,
        taskbar_win_frame,
        workspace_bar_frame=None,
        num_workspaces: int = 4,
        theme_name: str = "win10",
        on_state_change=None,
    ):
        self.root = root
        self.workspace = workspace
        self.taskbar_win_frame = taskbar_win_frame
        self.workspace_bar_frame = workspace_bar_frame
        self.num_workspaces = max(1, int(num_workspaces))
        self.current_workspace = 1
        self.edge_snap_enabled = True
        self.security_domain = "work"
        self.theme_name = theme_name if theme_name in DESKTOP_THEMES else "win10"
        self.palette = dict(DESKTOP_THEMES[self.theme_name])
        self.on_state_change = on_state_change
        self.layout = WindowLayoutEngine()
        self.windows = {}
        self.order = []
        self.focused_id = None
        self._counter = 0
        self._snap_preview = None
        self._snap_zone = ""

        self.workspace.bind("<Configure>", self._on_workspace_resize)
        self._rebuild_workspace_bar()

    def set_security_domain(self, domain: str) -> None:
        self.security_domain = str(domain or "work").strip().lower()
        for win in list(self.windows.values()):
            win.set_active_style(win.win_id == self.focused_id)

    def show_snap_preview(self, zone: str) -> None:
        if zone == self._snap_zone and self._snap_preview is not None:
            return
        self.hide_snap_preview()
        import tkinter as tk

        aw, ah = self.workspace_size()
        if zone == "top":
            x, y, w, h = 6, 6, aw - 12, ah - 12
        elif zone == "left":
            x, y, w, h = 6, 6, (aw // 2) - 9, ah - 12
        elif zone == "right":
            x, y, w, h = (aw // 2) + 3, 6, (aw - aw // 2) - 9, ah - 12
        else:
            return
        p = self.palette
        ov = tk.Canvas(
            self.workspace,
            bg=p["desktop"],
            highlightthickness=2,
            highlightbackground=p["cyan"],
            bd=0,
        )
        ov.place(x=x, y=y, width=max(80, w), height=max(80, h))
        ov.create_rectangle(6, 6, max(74, w - 6), max(74, h - 6), outline=p["cyan"], dash=(6, 4), width=2)
        tk.Misc.lift(ov)
        focused = self.focused_window()
        if focused is not None:
            focused._lift_pair()
        self._snap_preview = ov
        self._snap_zone = zone

    def hide_snap_preview(self) -> None:
        if self._snap_preview is not None:
            try:
                self._snap_preview.destroy()
            except Exception:
                pass
            self._snap_preview = None
        self._snap_zone = ""

    def set_theme(self, theme_name: str) -> None:
        if theme_name not in DESKTOP_THEMES:
            return
        self.theme_name = theme_name
        self.palette = dict(DESKTOP_THEMES[theme_name])
        PALETTE.clear()
        PALETTE.update(self.palette)
        for wid, win in self.windows.items():
            win.set_active_style(wid == self.focused_id and win.is_visible_in_current_workspace())
        self._rebuild_taskbar()
        self._rebuild_workspace_bar()

    def workspace_size(self) -> tuple:
        w = self.workspace.winfo_width()
        h = self.workspace.winfo_height()
        if w < 100 or h < 100:
            w = max(960, self.root.winfo_width())
            h = max(560, self.root.winfo_height() - 48)
        return w, h

    def _on_workspace_resize(self, _event=None) -> None:
        for win in list(self.windows.values()):
            if win.is_visible_in_current_workspace():
                win._place_current()

    def open_window(
        self,
        title: str,
        icon_tag: str = "APP",
        width: int = 790,
        height: int = 510,
        singleton_key: str = "",
    ) -> DesktopWindow:
        if singleton_key and singleton_key in self.windows:
            existing = self.windows[singleton_key]
            existing.focus()
            return existing

        self._counter += 1
        win_id = singleton_key or ("win_%d" % self._counter)
        aw, ah = self.workspace_size()
        ws_count = sum(1 for w in self.windows.values() if w.workspace_idx == self.current_workspace)
        offset = (ws_count % 7) * 28
        x = min(max(24, 136 + offset), max(24, aw - width - 20))
        y = min(max(18, 22 + offset), max(18, ah - height - 20))

        win = DesktopWindow(
            self,
            win_id,
            title,
            icon_tag,
            x,
            y,
            width,
            height,
            workspace_idx=self.current_workspace,
        )
        self.windows[win_id] = win
        self.order.append(win_id)
        self._rebuild_taskbar()
        self._rebuild_workspace_bar()
        win.focus()
        return win

    def switch_workspace(self, ws_idx: int) -> None:
        target = max(1, min(self.num_workspaces, int(ws_idx)))
        if target == self.current_workspace:
            return
        self.hide_snap_preview()
        self.current_workspace = target
        top_wid = None
        for wid in self.order:
            win = self.windows.get(wid)
            if win is None:
                continue
            if win.is_visible_in_current_workspace():
                win._place_current()
                win._lift_pair()
                top_wid = wid
            else:
                win._hide_pair()
        self.focused_id = top_wid
        for wid, win in self.windows.items():
            win.set_active_style(wid == self.focused_id and win.is_visible_in_current_workspace())
        self._rebuild_taskbar()
        self._rebuild_workspace_bar()
        if self.on_state_change:
            self.on_state_change()

    def move_window_to_workspace(self, win_id: str, ws_idx: int) -> None:
        win = self.windows.get(win_id)
        if win is None:
            return
        target = max(1, min(self.num_workspaces, int(ws_idx)))
        win.workspace_idx = target
        win.set_status("Movida para Area %d" % target)
        if target != self.current_workspace:
            win._hide_pair()
            if self.focused_id == win_id:
                self.focused_id = None
                for wid in reversed(self.order):
                    cand = self.windows.get(wid)
                    if cand and cand.is_visible_in_current_workspace():
                        self.focused_id = wid
                        break
        else:
            win._place_current()
        for wid, w in self.windows.items():
            w.set_active_style(wid == self.focused_id and w.is_visible_in_current_workspace())
        self._rebuild_taskbar()
        self._rebuild_workspace_bar()

    def set_focused(self, win_id: str) -> None:
        if win_id not in self.windows:
            return
        self.focused_id = win_id
        if win_id in self.order:
            self.order.remove(win_id)
            self.order.append(win_id)
        for wid, win in self.windows.items():
            win.set_active_style(wid == win_id and win.is_visible_in_current_workspace())
        self._rebuild_taskbar()
        if self.on_state_change:
            self.on_state_change()

    def on_window_state_change(self, win_id: str) -> None:
        if self.focused_id == win_id and win_id in self.windows and self.windows[win_id].minimized:
            self.focused_id = None
            for wid in reversed(self.order):
                cand = self.windows.get(wid)
                if cand and cand.is_visible_in_current_workspace():
                    self.focused_id = wid
                    break
        for wid, win in self.windows.items():
            win.set_active_style(wid == self.focused_id and win.is_visible_in_current_workspace())
        self._rebuild_taskbar()

    def unregister_window(self, win_id: str) -> None:
        self.windows.pop(win_id, None)
        if win_id in self.order:
            self.order.remove(win_id)
        if self.focused_id == win_id:
            self.focused_id = None
            for wid in reversed(self.order):
                cand = self.windows.get(wid)
                if cand and cand.is_visible_in_current_workspace():
                    self.focused_id = wid
                    break
        for wid, win in self.windows.items():
            win.set_active_style(wid == self.focused_id and win.is_visible_in_current_workspace())
        self._rebuild_taskbar()
        self._rebuild_workspace_bar()

    def toggle_window_from_taskbar(self, win_id: str) -> None:
        win = self.windows.get(win_id)
        if win is None:
            return
        if win.workspace_idx != self.current_workspace:
            self.switch_workspace(win.workspace_idx)
            win.focus()
            return
        if win.minimized:
            win.restore()
        elif self.focused_id == win_id:
            win.minimize()
        else:
            win.focus()

    def focused_window(self):
        if self.focused_id and self.focused_id in self.windows:
            return self.windows[self.focused_id]
        return None

    def cycle_focus(self) -> None:
        cur = [wid for wid in self.order if wid in self.windows and self.windows[wid].workspace_idx == self.current_workspace]
        if not cur:
            return
        self.windows[cur[0]].focus()

    def close_focused(self) -> None:
        win = self.focused_window()
        if win is not None:
            win.close()

    def minimize_all(self) -> None:
        for win in list(self.windows.values()):
            if win.workspace_idx == self.current_workspace and not win.minimized:
                win.minimize()

    def arrange_cascade(self) -> None:
        vis = [
            self.windows[wid]
            for wid in self.order
            if wid in self.windows and self.windows[wid].workspace_idx == self.current_workspace
        ]
        if not vis:
            return
        aw, ah = self.workspace_size()
        rects = self.layout.cascade(len(vis), aw, ah)
        for win, (x, y, w, h) in zip(vis, rects):
            win.maximized = False
            win.snapped = ""
            win.max_btn.configure(text="[]")
            win.minimized = False
            win.apply_geometry(x, y, w, h)
            win._lift_pair()
        vis[-1].focus()

    def arrange_tile(self) -> None:
        vis = [
            self.windows[wid]
            for wid in self.order
            if wid in self.windows and self.windows[wid].workspace_idx == self.current_workspace
        ]
        if not vis:
            return
        aw, ah = self.workspace_size()
        rects = self.layout.tile(len(vis), aw, ah)
        for win, (x, y, w, h) in zip(vis, rects):
            win.maximized = False
            win.snapped = ""
            win.max_btn.configure(text="[]")
            win.minimized = False
            win.apply_geometry(x, y, w, h)
            win._lift_pair()
        vis[-1].focus()

    def _rebuild_workspace_bar(self) -> None:
        if self.workspace_bar_frame is None:
            return
        import tkinter as tk

        p = self.palette
        for child in self.workspace_bar_frame.winfo_children():
            child.destroy()

        for idx in range(1, self.num_workspaces + 1):
            is_cur = idx == self.current_workspace
            has_wins = any(w.workspace_idx == idx for w in self.windows.values())
            lbl = "%d*" % idx if (has_wins and not is_cur) else str(idx)
            tk.Button(
                self.workspace_bar_frame,
                text=lbl,
                command=lambda n=idx: self.switch_workspace(n),
                bg=p["cyan"] if is_cur else p["card"],
                fg="#070B14" if is_cur else (p["text"] if has_wins else p["muted"]),
                activebackground=p["hover"],
                activeforeground=p["cyan"],
                font=("Consolas", 8, "bold"),
                width=2,
                relief=tk.FLAT,
                pady=4,
                cursor="hand2",
            ).pack(side=tk.LEFT, padx=2, pady=7)

    def _rebuild_taskbar(self) -> None:
        import tkinter as tk

        p = self.palette
        for child in self.taskbar_win_frame.winfo_children():
            child.destroy()

        ws_wins = [(wid, w) for wid, w in self.windows.items() if w.workspace_idx == self.current_workspace]
        for wid, win in ws_wins:
            is_active = wid == self.focused_id and not win.minimized
            accent = win._accent_color()
            bg = p["title_active"] if is_active else p["card"]
            fg = p["text"] if is_active else (p["muted"] if win.minimized else p["text"])
            label = "%s  %s" % (win.icon_tag, win.title)
            if len(label) > 22:
                label = label[:20] + ".."

            # Wrapper com barra indicadora inferior estilo Windows 11 / KDE
            pill = tk.Frame(self.taskbar_win_frame, bg=bg)
            pill.pack(side=tk.LEFT, padx=3, pady=5)

            btn = tk.Button(
                pill,
                text=label,
                command=lambda w_id=wid: self.toggle_window_from_taskbar(w_id),
                bg=bg,
                fg=fg,
                activebackground=p["hover"],
                activeforeground=accent,
                font=("Segoe UI", 8, "bold" if is_active else "normal"),
                relief=tk.FLAT,
                padx=10,
                pady=4,
                cursor="hand2",
                bd=0,
            )
            btn.pack(side=tk.TOP, fill=tk.X)

            ind_color = accent if is_active else (p["border_inactive"] if win.minimized else p["muted"])
            ind_pad = 4 if is_active else (16 if win.minimized else 10)
            tk.Frame(pill, bg=ind_color, height=2).pack(side=tk.BOTTOM, fill=tk.X, padx=ind_pad, pady=(0, 1))
