"""OnixDesktop - layout moderno hibrido (Top Bar + Dock Flutuante Centralizado) com Copiar/Recortar/Colar.

Arquitetura moderna estilo Windows 11 / macOS / GNOME (100% Python stdlib tkinter):
    - Barra Superior (34px): Menu ONIX, Workspaces 1..4, janela ativa, relogio central,
      indicador de Area de Transferencia (clipboard), SHA-256, layouts e notificacoes
    - Dock Flutuante Centralizado na base: busca Spotlight, icones vetoriais dos 7 apps
      e pilulas de janelas abertas/minimizadas com indicador luminoso inferior
    - Copiar / Recortar / Colar completos:
        * Texto: menu de contexto (botao direito) + Ctrl+C / Ctrl+X / Ctrl+V / Ctrl+A
          em TODOS os campos Entry/Text + botoes dedicados no Editor, Terminal, Monitor e Seguranca
        * Arquivos/Pastas: Copiar (Ctrl+C), Recortar (Ctrl+X) e Colar (Ctrl+V) no Explorador
          via files.copy / files.move com confirmacao humana modal (s/N), auditoria SHA-256 e --jail
"""

import math
import os
import re
import shutil
import threading
import time

from onixos.agents.system_agent import get_disk_stats, get_memory_stats
from onixos.core.help_system import HelpSystem
from onixos.core.intent import Action, Intent
from onixos.core.prompt_engine import PROMPT_MODES, PROMPT_TEMPLATES, PromptEngine, is_sensitive_command
from onixos.security.native_bridge import get_native_bridge
from onixos.security.permissions import SECURITY_DOMAINS, PermissionPolicy
from onixos.shell.window_manager import APP_ACCENT_KEYS, DESKTOP_THEMES, PALETTE, WindowManager

DESKTOP_ICONS = [
    ("TERM", "Terminal\nOnix", "terminal"),
    ("OFF", "Onix\nOffice", "office"),
    ("ARQ", "Arquivos", "files"),
    ("MON", "Monitor\nSistema", "monitor"),
    ("SEC", "Centro\nSeguranca", "security"),
    ("KALI", "Kali\nSecOps", "kali"),
    ("BRAIN", "Onix IA", "brain"),
    ("PKG", "Pacotes &\nTCC", "packages"),
    ("EDIT", "Bloco de\nNotas", "editor"),
    ("CFG", "Configu-\nracoes", "settings"),
    ("HELP", "Ajuda &\nGuias", "help"),
]


def _hex_to_rgb(h: str) -> tuple:
    h = h.lstrip("#")
    return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)


def _lerp_color(c1: str, c2: str, t: float) -> str:
    r1, g1, b1 = _hex_to_rgb(c1)
    r2, g2, b2 = _hex_to_rgb(c2)
    r = int(r1 + (r2 - r1) * t)
    g = int(g1 + (g2 - g1) * t)
    b = int(b1 + (b2 - b1) * t)
    return "#%02x%02x%02x" % (r, g, b)


def _draw_vector_icon(canvas, tag: str, accent: str, bg_tile: str, text_fg: str, size: int = 44) -> None:
    """Desenha icone vetorial nitido escalavel no Canvas (padrao 44x44 ou 32x32 no Dock)."""
    canvas.delete("all")
    s = size / 44.0

    def sc(*coords):
        return [int(round(c * s)) for c in coords]

    w2 = max(1, int(round(2 * s)))
    canvas.create_rectangle(*sc(3, 3, 41, 41), fill=bg_tile, outline=accent, width=1)
    if tag == "TERM":
        canvas.create_line(*sc(12, 16, 19, 22, 12, 28), fill=accent, width=w2, capstyle="round", joinstyle="round")
        canvas.create_line(*sc(22, 28, 32, 28), fill=text_fg, width=w2, capstyle="round")
    elif tag == "ARQ":
        canvas.create_polygon(*sc(10, 14, 19, 14, 22, 17, 34, 17, 34, 31, 10, 31), fill="", outline=accent, width=w2)
        canvas.create_line(*sc(10, 20, 34, 20), fill=accent, width=1)
    elif tag == "OFF":
        canvas.create_rectangle(*sc(10, 10, 34, 34), outline=accent, width=w2)
        canvas.create_line(*sc(10, 18, 34, 18), fill=accent, width=1)
        canvas.create_line(*sc(19, 18, 19, 34), fill=accent, width=1)
        canvas.create_line(*sc(22, 23, 30, 23), fill=text_fg, width=w2)
        canvas.create_line(*sc(22, 28, 30, 28), fill=text_fg, width=w2)
    elif tag == "MON":
        canvas.create_rectangle(*sc(9, 12, 35, 31), outline=accent, width=1)
        canvas.create_line(*sc(11, 23, 16, 23, 19, 16, 23, 28, 26, 20, 29, 23, 33, 23), fill=accent, width=w2)
    elif tag == "SEC":
        canvas.create_polygon(*sc(22, 9, 33, 13, 32, 24, 22, 34, 12, 24, 11, 13), fill="", outline=accent, width=w2)
        canvas.create_line(*sc(17, 21, 21, 25, 28, 17), fill=text_fg, width=w2, capstyle="round", joinstyle="round")
    elif tag == "KALI":
        canvas.create_oval(*sc(10, 10, 34, 34), outline=accent, width=w2)
        canvas.create_oval(*sc(16, 16, 28, 28), outline=text_fg, width=1)
        canvas.create_line(*sc(22, 7, 22, 37), fill=accent, width=1)
        canvas.create_line(*sc(7, 22, 37, 22), fill=accent, width=1)
    elif tag == "BRAIN":
        canvas.create_polygon(*sc(22, 8, 34, 15, 34, 29, 22, 36, 10, 29, 10, 15), fill="", outline=accent, width=w2)
        canvas.create_line(*sc(15, 18, 22, 22, 29, 18), fill=text_fg, width=w2)
        canvas.create_line(*sc(22, 22, 22, 31), fill=accent, width=w2)
        for nx, ny in ((15, 18), (29, 18), (22, 22), (22, 31)):
            canvas.create_oval(*sc(nx - 2, ny - 2, nx + 2, ny + 2), fill=accent, outline=text_fg)
    elif tag == "PKG":
        canvas.create_polygon(*sc(22, 9, 34, 15, 34, 29, 22, 35, 10, 29, 10, 15), fill="", outline=accent, width=w2)
        canvas.create_line(*sc(10, 15, 22, 21, 34, 15), fill=text_fg, width=w2)
        canvas.create_line(*sc(22, 21, 22, 35), fill=accent, width=w2)
    elif tag == "EDIT":
        canvas.create_rectangle(*sc(12, 10, 32, 34), outline=accent, width=w2)
        canvas.create_line(*sc(16, 17, 28, 17), fill=text_fg, width=w2)
        canvas.create_line(*sc(16, 22, 28, 22), fill=accent, width=w2)
        canvas.create_line(*sc(16, 27, 24, 27), fill=text_fg, width=w2)
    elif tag == "CFG":
        for y_pos, knob_x in ((15, 26), (22, 17), (29, 28)):
            canvas.create_line(*sc(11, y_pos, 33, y_pos), fill=text_fg, width=1)
            canvas.create_oval(*sc(knob_x - 3, y_pos - 3, knob_x + 3, y_pos + 3), fill=accent, outline=accent)
    else:
        canvas.create_oval(*sc(11, 11, 33, 33), outline=accent, width=w2)
        canvas.create_text(*sc(22, 22), text="?", fill=text_fg, font=("Segoe UI", max(9, int(13 * s)), "bold"))


class OnixDesktop:
    def __init__(self, config, core, origin, router, prompt_engine=None):
        self.config = config
        self.core = core
        self.origin = origin
        self.router = router
        self.prompt_engine = prompt_engine or PromptEngine()
        self.help_system = HelpSystem()
        self._cmd_history = []
        self._hist_idx = -1

    def run(self) -> int:
        try:
            import tkinter as tk
            from tkinter import messagebox, simpledialog, ttk
        except Exception as exc:
            print("[ERRO] Interface grafica indisponivel (tkinter ausente: %s)." % exc)
            print("       Em sessao remota/headless, use o Console CLI ou o Web HUD: node web-dashboard/server.mjs")
            return 1

        try:
            root = tk.Tk()
        except Exception as exc:
            print("[ERRO] Nao foi possivel inicializar a area grafica (DISPLAY/RDP/WSLg): %s" % exc)
            print("       Dica: verifique a variavel DISPLAY (Linux/WSL) ou use o Web HUD: node web-dashboard/server.mjs")
            return 1

        root.title("%s v%s // Onix AI-Native Desktop" % (self.config.system_name, self.config.version))
        sw = max(800, root.winfo_screenwidth() or 1280)
        sh = max(600, root.winfo_screenheight() or 720)
        init_w = min(1340, max(860, sw - 48))
        init_h = min(820, max(560, sh - 76))
        pos_x = max(0, (sw - init_w) // 2)
        pos_y = max(0, (sh - init_h) // 2 - 12)
        root.geometry("%dx%d+%d+%d" % (init_w, init_h, pos_x, pos_y))
        root.minsize(min(820, sw - 20), min(520, sh - 40))

        cfg_theme = getattr(self.config, "default_theme", "onix_dark")
        init_theme = cfg_theme if (cfg_theme in DESKTOP_THEMES and cfg_theme != "cyber") else "onix_dark"
        PALETTE.clear()
        PALETTE.update(DESKTOP_THEMES[init_theme])
        root.configure(bg=PALETTE["desktop"])

        ui_state = {
            "show_grid": True,
            "show_widget": True,
            "notifications": [],
            "toast_frame": None,
            "notif_drawer": None,
            "clip_drawer": None,
            "cc_drawer": None,
            "icon_canvases": [],
            "dock_canvases": [],
            "file_clipboard": {"mode": "", "path": ""},  # mode: "copy" | "cut"
            "text_clip_history": [],  # Historico Win+V / Klipper (ultimos 15 recortes)
        }

        style = ttk.Style()
        try:
            style.theme_use("clam")
        except Exception:
            pass

        def apply_ttk_theme():
            p = wm.palette
            style.configure("TNotebook", background=p["win_bg"], borderwidth=0)
            style.configure(
                "TNotebook.Tab",
                background=p["card"],
                foreground=p["muted"],
                padding=[12, 6],
                font=("Segoe UI", 9, "bold"),
            )
            style.map(
                "TNotebook.Tab",
                background=[("selected", p["title_active"])],
                foreground=[("selected", p["cyan"])],
            )
            style.configure("TCombobox", fieldbackground=p["card"], background=p["card"], foreground=p["text"])
            style.configure(
                "Onix.Vertical.TScrollbar",
                background=p["card"],
                troughcolor=p["surface"],
                bordercolor=p["surface"],
                arrowcolor=p["cyan"],
                relief="flat",
            )
            style.map("Onix.Vertical.TScrollbar", background=[("active", p["hover"])])
            style.configure(
                "Onix.Treeview",
                background=p["card"],
                fieldbackground=p["card"],
                foreground=p["text"],
                rowheight=24,
                font=("Consolas", 9),
                borderwidth=0,
            )
            style.configure(
                "Onix.Treeview.Heading",
                background=p["title_active"],
                foreground=p["cyan"],
                font=("Segoe UI", 8, "bold"),
                relief="flat",
            )
            style.map("Onix.Treeview", background=[("selected", p["cyan"])], foreground=[("selected", "#070B14")])

        # =====================================================================
        # CLIPBOARD UNIVERSAL DE TEXTO (COPIAR / RECORTAR / COLAR / SELECIONAR)
        # =====================================================================
        def _push_clip_history(text_val: str) -> None:
            clean = (text_val or "").strip()
            if not clean or is_sensitive_command(clean):
                return
            snippet = clean[:400]
            hist = ui_state["text_clip_history"]
            if snippet in hist:
                hist.remove(snippet)
            hist.insert(0, snippet)
            if len(hist) > 15:
                del hist[15:]
            try:
                update_clip_badge()
            except Exception:
                pass

        def text_copy(widget) -> bool:
            try:
                if isinstance(widget, tk.Text):
                    if widget.tag_ranges("sel"):
                        sel = widget.get("sel.first", "sel.last")
                    else:
                        sel = widget.get("1.0", "end-1c")
                else:
                    if widget.selection_present():
                        sel = widget.selection_get()
                    else:
                        sel = widget.get()
                if sel:
                    root.clipboard_clear()
                    root.clipboard_append(sel)
                    root.update_idletasks()
                    _push_clip_history(sel)
                    return True
            except Exception:
                pass
            return False

        def text_cut(widget) -> bool:
            try:
                if str(widget.cget("state")) == "disabled":
                    return False
                if isinstance(widget, tk.Text):
                    if not widget.tag_ranges("sel"):
                        return False
                    sel = widget.get("sel.first", "sel.last")
                    root.clipboard_clear()
                    root.clipboard_append(sel)
                    widget.delete("sel.first", "sel.last")
                    _push_clip_history(sel)
                    return True
                if widget.selection_present():
                    sel = widget.selection_get()
                    root.clipboard_clear()
                    root.clipboard_append(sel)
                    widget.delete("sel.first", "sel.last")
                    _push_clip_history(sel)
                    return True
            except Exception:
                pass
            return False

        def text_paste(widget) -> bool:
            try:
                if str(widget.cget("state")) == "disabled":
                    return False
                clip = root.clipboard_get()
                if not clip:
                    return False
                if isinstance(widget, tk.Text):
                    if widget.tag_ranges("sel"):
                        widget.delete("sel.first", "sel.last")
                    widget.insert(tk.INSERT, clip)
                else:
                    if widget.selection_present():
                        widget.delete("sel.first", "sel.last")
                    widget.insert(tk.INSERT, clip)
                return True
            except Exception:
                return False

        def text_select_all(widget):
            try:
                if isinstance(widget, tk.Text):
                    widget.tag_add("sel", "1.0", "end-1c")
                    widget.mark_set(tk.INSERT, "end-1c")
                else:
                    widget.selection_range(0, tk.END)
                    widget.icursor(tk.END)
            except Exception:
                pass
            return "break"

        def attach_clipboard_menu(widget, readonly: bool = False) -> None:
            """Adiciona menu de contexto (Copiar/Recortar/Colar/Selecionar Tudo) + Ctrl+A."""
            widget.bind("<Control-a>", lambda _e, w=widget: text_select_all(w))
            widget.bind("<Control-A>", lambda _e, w=widget: text_select_all(w))
            if readonly:
                widget.bind("<Control-c>", lambda _e, w=widget: (text_copy(w), "break")[1])
                widget.bind("<Control-C>", lambda _e, w=widget: (text_copy(w), "break")[1])

            def _popup(event, w=widget):
                p = wm.palette
                m = tk.Menu(
                    root,
                    tearoff=0,
                    bg=p["surface"],
                    fg=p["text"],
                    activebackground=p["cyan"],
                    activeforeground="#060A14",
                )
                is_ro = readonly or (str(w.cget("state")) == "disabled")
                if not is_ro:
                    m.add_command(label="Recortar   (Ctrl+X)", command=lambda: text_cut(w))
                m.add_command(label="Copiar     (Ctrl+C)", command=lambda: text_copy(w))
                if not is_ro:
                    m.add_command(label="Colar      (Ctrl+V)", command=lambda: text_paste(w))
                m.add_separator()
                m.add_command(label="Selecionar Tudo (Ctrl+A)", command=lambda: text_select_all(w))
                try:
                    m.tk_popup(event.x_root, event.y_root)
                finally:
                    m.grab_release()

            widget.bind("<Button-3>", _popup)

        def make_scrolled_text(parent, font=("Consolas", 9), bg="#050912", readonly=True):
            holder = tk.Frame(parent, bg=bg)
            sb = ttk.Scrollbar(holder, orient=tk.VERTICAL, style="Onix.Vertical.TScrollbar")
            sb.pack(side=tk.RIGHT, fill=tk.Y)
            txt = tk.Text(
                holder,
                bg=bg,
                fg=wm.palette["text"],
                insertbackground=wm.palette["cyan"],
                font=font,
                wrap=tk.WORD,
                relief=tk.FLAT,
                padx=11,
                pady=9,
                yscrollcommand=sb.set,
                selectbackground=wm.palette["cyan"],
                selectforeground="#060A14",
            )
            txt.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
            sb.configure(command=txt.yview)
            setup_text_tags(txt)
            if readonly:
                txt.configure(state=tk.DISABLED)
            attach_clipboard_menu(txt, readonly=readonly)
            return holder, txt

        # =====================================================================
        # AREA DE TRABALHO PRINCIPAL + BARRA DE TAREFAS INFERIOR ONIX OS
        # =====================================================================
        popups = {"start": None, "spotlight": None, "switcher": None}

        def close_popups():
            for key in ("start", "spotlight", "switcher"):
                if popups[key] is not None:
                    try:
                        popups[key].destroy()
                    except Exception:
                        pass
                    popups[key] = None
            for dkey in ("notif_drawer", "clip_drawer", "cc_drawer"):
                if ui_state[dkey] is not None:
                    try:
                        ui_state[dkey].destroy()
                    except Exception:
                        pass
                    ui_state[dkey] = None

        workspace = tk.Frame(root, bg=PALETTE["desktop"])
        workspace.pack(fill=tk.BOTH, expand=True, side=tk.TOP)

        wallpaper = tk.Canvas(workspace, bg=PALETTE["desktop"], highlightthickness=0, bd=0)
        wallpaper.place(relx=0, rely=0, relwidth=1, relheight=1)

        taskbar_line = tk.Frame(root, bg=PALETTE["border_inactive"], height=1)
        taskbar_line.pack(fill=tk.X, side=tk.BOTTOM)

        taskbar = tk.Frame(root, bg=PALETTE["taskbar"], height=44, bd=0)
        taskbar.pack(fill=tk.X, side=tk.BOTTOM)
        taskbar.pack_propagate(False)

        # Botao Iniciar exclusivo Onix OS (emblema Hexagono Prisma Onix)
        start_btn = tk.Frame(taskbar, bg=PALETTE["taskbar"], width=48, height=44, cursor="hand2")
        start_btn.pack(side=tk.LEFT, fill=tk.Y)
        start_btn.pack_propagate(False)
        start_cv = tk.Canvas(start_btn, width=22, height=22, bg=PALETTE["taskbar"], highlightthickness=0, bd=0, cursor="hand2")
        start_cv.place(relx=0.5, rely=0.5, anchor="center")

        def draw_onix_start_logo(color: str, bg_c: str):
            start_btn.configure(bg=bg_c)
            start_cv.configure(bg=bg_c)
            start_cv.delete("all")
            # Emblema exclusivo Onix OS: hexagono prismatico + nucleo neural central
            start_cv.create_polygon(11, 1, 20, 6, 20, 16, 11, 21, 2, 16, 2, 6, fill="", outline=color, width=2)
            start_cv.create_polygon(11, 6, 15, 11, 11, 16, 7, 11, fill=color, outline="")

        draw_onix_start_logo(PALETTE["cyan"], PALETTE["taskbar"])

        # Barra de Pesquisa integrada na barra de tarefas Onix OS
        tb_search_box = tk.Frame(
            taskbar,
            bg=PALETTE["card"],
            highlightthickness=1,
            highlightbackground=PALETTE["border_inactive"],
            height=30,
        )
        tb_search_box.pack(side=tk.LEFT, padx=(4, 6), pady=7)
        search_btn = tk.Button(
            tb_search_box,
            text="[?]",
            bg=PALETTE["card"],
            fg=PALETTE["cyan"],
            activebackground=PALETTE["hover"],
            activeforeground=PALETTE["text"],
            font=("Consolas", 8, "bold"),
            relief=tk.FLAT,
            padx=6,
            pady=3,
            cursor="hand2",
        )
        search_btn.pack(side=tk.LEFT)

        tb_search_var = tk.StringVar()
        tb_search_entry = tk.Entry(
            tb_search_box,
            textvariable=tb_search_var,
            bg=PALETTE["card"],
            fg=PALETTE["muted"],
            insertbackground=PALETTE["cyan"],
            font=("Segoe UI", 9),
            relief=tk.FLAT,
            width=20,
        )
        tb_search_entry.pack(side=tk.LEFT, padx=(0, 8), ipady=2)
        tb_search_entry.insert(0, "Pesquisar no Onix...")

        def _tb_s_in(_e):
            if tb_search_var.get() == "Pesquisar no Onix...":
                tb_search_var.set("")
                tb_search_entry.configure(fg=wm.palette["text"])
                tb_search_box.configure(highlightbackground=wm.palette["border_active"])

        def _tb_s_out(_e):
            if not tb_search_var.get().strip():
                tb_search_var.set("Pesquisar no Onix...")
                tb_search_entry.configure(fg=wm.palette["muted"])
            tb_search_box.configure(highlightbackground=wm.palette["border_inactive"])

        def _tb_s_enter(_e=None):
            q = tb_search_var.get().strip()
            if not q or q == "Pesquisar no Onix...":
                toggle_spotlight()
                return
            tb_search_var.set("")
            open_terminal(q)

        tb_search_entry.bind("<FocusIn>", _tb_s_in)
        tb_search_entry.bind("<FocusOut>", _tb_s_out)
        tb_search_entry.bind("<Return>", _tb_s_enter)
        attach_clipboard_menu(tb_search_entry, readonly=False)

        # Botao Visao de Tarefas (Task View) + Areas de Trabalho 1..4
        taskview_btn = tk.Button(
            taskbar,
            text="[||]",
            bg=PALETTE["taskbar"],
            fg=PALETTE["text"],
            activebackground=PALETTE["hover"],
            activeforeground=PALETTE["cyan"],
            font=("Consolas", 8, "bold"),
            relief=tk.FLAT,
            padx=7,
            pady=4,
            cursor="hand2",
        )
        taskview_btn.pack(side=tk.LEFT, padx=(0, 2), fill=tk.Y)

        ws_bar = tk.Frame(taskbar, bg=PALETTE["taskbar"])
        ws_bar.pack(side=tk.LEFT, padx=(0, 4))

        # Icones fixados na barra de tarefas + botoes das janelas abertas
        dock_apps_frame = tk.Frame(taskbar, bg=PALETTE["taskbar"])
        dock_apps_frame.pack(side=tk.LEFT, padx=(2, 4))

        tb_sep = tk.Frame(taskbar, bg=PALETTE["border_inactive"], width=1, height=26)
        tb_sep.pack(side=tk.LEFT, padx=4, pady=9)

        taskbar_wins = tk.Frame(taskbar, bg=PALETTE["taskbar"])
        taskbar_wins.pack(side=tk.LEFT, fill=tk.Y)

        # Area de Notificacao (System Tray) a direita
        tray = tk.Frame(taskbar, bg=PALETTE["taskbar"])
        tray.pack(side=tk.RIGHT, fill=tk.Y)

        # Fatia vertical "Mostrar Area de Trabalho" (Peek) no extremo direito
        peek_btn = tk.Frame(tray, bg=PALETTE["border_inactive"], width=6, cursor="hand2")
        peek_btn.pack(side=tk.RIGHT, fill=tk.Y, padx=(4, 0))

        # Botao Central de Acoes (Action Center Onix OS)
        notif_btn = tk.Button(
            tray,
            text="[0]",
            bg=PALETTE["taskbar"],
            fg=PALETTE["text"],
            activebackground=PALETTE["hover"],
            activeforeground=PALETTE["cyan"],
            font=("Consolas", 8, "bold"),
            relief=tk.FLAT,
            padx=8,
            cursor="hand2",
        )
        notif_btn.pack(side=tk.RIGHT, fill=tk.Y)

        # Relogio da barra de tarefas em 2 linhas (HH:MM / DD/MM/AAAA)
        clock_box = tk.Frame(tray, bg=PALETTE["taskbar"], padx=8, cursor="hand2")
        clock_box.pack(side=tk.RIGHT, fill=tk.Y)
        clock_time_lbl = tk.Label(clock_box, text="00:00", bg=PALETTE["taskbar"], fg=PALETTE["text"], font=("Segoe UI", 8, "bold"))
        clock_time_lbl.pack(pady=(5, 0))
        clock_date_lbl = tk.Label(clock_box, text="00/00/0000", bg=PALETTE["taskbar"], fg=PALETTE["muted"], font=("Segoe UI", 7))
        clock_date_lbl.pack(pady=(0, 3))

        # Botao Rapido Control Center (Rede/Audio/Temas)
        cc_btn = tk.Button(
            tray,
            text="CC",
            bg=PALETTE["taskbar"],
            fg=PALETTE["cyan"],
            activebackground=PALETTE["hover"],
            activeforeground=PALETTE["text"],
            font=("Consolas", 8, "bold"),
            relief=tk.FLAT,
            padx=6,
            cursor="hand2",
        )
        cc_btn.pack(side=tk.RIGHT, fill=tk.Y)

        audit_badge = tk.Label(
            tray,
            text="SHA-256: ...",
            bg=PALETTE["taskbar"],
            fg=PALETTE["emerald"],
            font=("Consolas", 7, "bold"),
            padx=6,
            cursor="hand2",
        )
        audit_badge.pack(side=tk.RIGHT, fill=tk.Y)

        active_dom_box = {"dom": getattr(getattr(self.router, "policy", None), "domain", getattr(self.config, "security_domain", "work"))}
        dom_meta = SECURITY_DOMAINS.get(active_dom_box["dom"], SECURITY_DOMAINS["work"])
        domain_badge = tk.Label(
            tray,
            text="DOM: %s" % dom_meta["label"],
            bg=PALETTE["card"],
            fg=PALETTE.get(dom_meta["color_key"], PALETTE["cyan"]),
            font=("Consolas", 7, "bold"),
            padx=7,
            pady=2,
            cursor="hand2",
        )
        domain_badge.pack(side=tk.RIGHT, padx=2, pady=10)

        def switch_live_domain(new_dom: str):
            nd = str(new_dom or "work").strip().lower()
            if nd not in SECURITY_DOMAINS:
                return
            active_dom_box["dom"] = nd
            self.config.security_domain = nd
            cur_role = getattr(getattr(self.router, "policy", None), "role", getattr(self.config, "role", "operator"))
            self.router.policy = PermissionPolicy(domain=nd, role=cur_role)
            wm.set_security_domain(nd)
            dm = SECURITY_DOMAINS[nd]
            domain_badge.configure(
                text="DOM: %s" % dm["label"],
                fg=wm.palette.get(dm["color_key"], wm.palette["cyan"]),
            )
            push_toast("Dominio de Seguranca: %s" % dm["label"], dm["desc"], "warn" if dm["readonly"] else "ok")

        def show_domain_menu(event):
            p_cur = wm.palette
            dm_menu = tk.Menu(root, tearoff=0, bg=p_cur["surface"], fg=p_cur["text"], activebackground=p_cur["cyan"], activeforeground="#060A14")
            for dk in ("work", "vault", "untrusted", "soc", "gaming"):
                meta = SECURITY_DOMAINS[dk]
                mark = "* " if dk == active_dom_box["dom"] else "  "
                dm_menu.add_command(
                    label="%s%s - %s" % (mark, meta["label"], meta["desc"][:38]),
                    command=lambda tgt=dk: switch_live_domain(tgt),
                )
            try:
                dm_menu.tk_popup(event.x_root, event.y_root)
            finally:
                dm_menu.grab_release()

        domain_badge.bind("<Button-1>", show_domain_menu)

        clip_badge = tk.Label(
            tray,
            text="Clip [0]",
            bg=PALETTE["taskbar"],
            fg=PALETTE["muted"],
            font=("Consolas", 7),
            padx=5,
            cursor="hand2",
        )
        clip_badge.pack(side=tk.RIGHT, fill=tk.Y)

        busy_badge = tk.Label(
            tray,
            text="*",
            bg=PALETTE["taskbar"],
            fg=PALETTE["emerald"],
            font=("Consolas", 9, "bold"),
            padx=4,
            cursor="hand2",
        )
        busy_badge.pack(side=tk.RIGHT, fill=tk.Y)

        sys_tray_lbl = tk.Label(
            tray,
            text="RAM --% | DSK --%",
            bg=PALETTE["taskbar"],
            fg=PALETTE["cyan"],
            font=("Consolas", 7, "bold"),
            padx=6,
            cursor="hand2",
        )
        sys_tray_lbl.pack(side=tk.RIGHT, fill=tk.Y)

        wm = WindowManager(
            root,
            workspace,
            taskbar_wins,
            workspace_bar_frame=ws_bar,
            num_workspaces=4,
            theme_name=init_theme,
        )
        wm.set_security_domain(active_dom_box["dom"])
        apply_ttk_theme()

        peek_btn.bind("<Button-1>", lambda _e: wm.minimize_all())
        peek_btn.bind("<Enter>", lambda _e: peek_btn.configure(bg=wm.palette["border_active"]))
        peek_btn.bind("<Leave>", lambda _e: peek_btn.configure(bg=wm.palette["border_inactive"]))

        def update_clip_badge():
            mode = ui_state["file_clipboard"]["mode"]
            path = ui_state["file_clipboard"]["path"]
            if mode and path:
                tag = "COPIAR" if mode == "copy" else "RECORTAR"
                name = os.path.basename(path)[:16]
                clip_badge.configure(
                    text="%s: %s" % (tag, name),
                    bg=wm.palette["card"],
                    fg=wm.palette["amber"] if mode == "cut" else wm.palette["cyan"],
                )
            else:
                n_hist = len(ui_state["text_clip_history"])
                clip_badge.configure(
                    text="Clip [%d]" % n_hist,
                    bg=wm.palette["card"] if n_hist else wm.palette["surface"],
                    fg=wm.palette["cyan"] if n_hist else wm.palette["muted"],
                )

        def toggle_clip_drawer(_evt=None):
            if ui_state["clip_drawer"] is not None:
                ui_state["clip_drawer"].destroy()
                ui_state["clip_drawer"] = None
                return
            close_popups()
            p = wm.palette
            dr = tk.Frame(root, bg=p["surface"], highlightbackground=p["cyan"], highlightthickness=1)
            ui_state["clip_drawer"] = dr
            hdr = tk.Frame(dr, bg=p["title_active"], padx=10, pady=6)
            hdr.pack(fill=tk.X)
            tk.Label(hdr, text="HISTORICO CLIPBOARD (Win+V)", bg=p["title_active"], fg=p["cyan"], font=("Segoe UI", 8, "bold")).pack(side=tk.LEFT)
            tk.Button(
                hdr,
                text="Limpar",
                command=lambda: (ui_state["text_clip_history"].clear(), update_clip_badge(), close_popups()),
                bg=p["card"],
                fg=p["muted"],
                font=("Segoe UI", 7),
                relief=tk.FLAT,
                padx=6,
                cursor="hand2",
            ).pack(side=tk.RIGHT)
            body = tk.Frame(dr, bg=p["surface"], padx=8, pady=6)
            body.pack(fill=tk.BOTH, expand=True)
            hist = ui_state["text_clip_history"]
            if not hist:
                tk.Label(body, text="Nenhum texto copiado ainda.\nUse Ctrl+C ou menu de contexto.", bg=p["surface"], fg=p["muted"], font=("Segoe UI", 8), justify=tk.LEFT).pack(anchor="w", pady=8)
            else:
                for item in hist[:10]:
                    preview = item.replace("\n", " ")[:46]
                    if len(item) > 46:
                        preview += "..."

                    def _restore(val=item):
                        root.clipboard_clear()
                        root.clipboard_append(val)
                        close_popups()
                        push_toast("Clipboard", "Item restaurado na area de transferencia.", "ok")

                    tk.Button(
                        body,
                        text=preview,
                        command=_restore,
                        bg=p["card"],
                        fg=p["text"],
                        activebackground=p["hover"],
                        activeforeground=p["cyan"],
                        font=("Consolas", 8),
                        anchor="w",
                        relief=tk.FLAT,
                        padx=8,
                        pady=4,
                        cursor="hand2",
                    ).pack(fill=tk.X, pady=2)
            dr.place(relx=1.0, x=-110, rely=1.0, y=-48, width=320, anchor="se")
            tk.Misc.lift(dr)

        clip_badge.bind("<Button-1>", toggle_clip_drawer)
        root.bind("<Control-Shift-V>", toggle_clip_drawer)
        root.bind("<Control-Shift-v>", toggle_clip_drawer)

        # === WIDGET ESPACIAL CONCEPT OS (RELOGIO + ANEIS RADIAIS + PROMPT NEURAL) ===
        desk_widget = tk.Frame(
            workspace,
            bg=PALETTE["surface"],
            highlightthickness=1,
            highlightbackground=PALETTE["border_active"],
        )
        dw_top_accent = tk.Frame(desk_widget, bg=PALETTE["cyan"], height=2)
        dw_top_accent.pack(fill=tk.X)

        dw_hdr = tk.Frame(desk_widget, bg=PALETTE["surface"], padx=14, pady=8)
        dw_hdr.pack(fill=tk.X)
        dw_time_lbl = tk.Label(dw_hdr, text="00:00", bg=PALETTE["surface"], fg=PALETTE["text"], font=("Segoe UI Light", 28, "bold"), anchor="w")
        dw_time_lbl.pack(fill=tk.X)
        dw_date_lbl = tk.Label(dw_hdr, text="", bg=PALETTE["surface"], fg=PALETTE["cyan"], font=("Consolas", 8, "bold"), anchor="w")
        dw_date_lbl.pack(fill=tk.X)

        dw_bars = tk.Frame(desk_widget, bg=PALETTE["surface"], padx=10, pady=4)
        dw_bars.pack(fill=tk.X)

        dw_ring_row = tk.Frame(dw_bars, bg=PALETTE["surface"])
        dw_ring_row.pack(fill=tk.X)

        dw_ram_cv = tk.Canvas(dw_ring_row, width=108, height=96, bg=PALETTE["surface"], highlightthickness=0)
        dw_ram_cv.pack(side=tk.LEFT, expand=True)
        dw_disk_cv = tk.Canvas(dw_ring_row, width=108, height=96, bg=PALETTE["surface"], highlightthickness=0)
        dw_disk_cv.pack(side=tk.LEFT, expand=True)

        dw_ram_lbl = tk.Label(dw_bars, text="RAM: --%", bg=PALETTE["surface"], fg=PALETTE["muted"], font=("Consolas", 7), anchor="w")
        dw_ram_lbl.pack(fill=tk.X, padx=4)
        dw_disk_lbl = tk.Label(dw_bars, text="DISCO: --%", bg=PALETTE["surface"], fg=PALETTE["muted"], font=("Consolas", 7), anchor="w")
        dw_disk_lbl.pack(fill=tk.X, padx=4)

        dw_sec_lbl = tk.Label(
            desk_widget,
            text="DOM: %s | %d Agentes | SHA-256 OK" % (dom_meta["label"], len(self.router.agents)),
            bg=PALETTE["card"],
            fg=PALETTE["emerald"],
            font=("Consolas", 8, "bold"),
            padx=10,
            pady=6,
            anchor="w",
        )
        dw_sec_lbl.pack(fill=tk.X, padx=12, pady=(6, 4))

        dw_prompt_row = tk.Frame(desk_widget, bg=PALETTE["surface"], padx=12, pady=3)
        dw_prompt_row.pack(fill=tk.X)
        dw_cmd_var = tk.StringVar()
        dw_cmd_entry = tk.Entry(
            dw_prompt_row,
            textvariable=dw_cmd_var,
            bg="#050812",
            fg=PALETTE["text"],
            insertbackground=PALETTE["cyan"],
            font=("Consolas", 8),
            relief=tk.FLAT,
            highlightthickness=1,
            highlightbackground=PALETTE["border_inactive"],
        )
        dw_cmd_entry.pack(fill=tk.X, ipady=4)
        dw_cmd_entry.insert(0, "comando rapido + Enter...")
        dw_cmd_entry.configure(fg=PALETTE["muted"])

        def _dw_focus_in(_e):
            if dw_cmd_var.get() == "comando rapido + Enter...":
                dw_cmd_var.set("")
                dw_cmd_entry.configure(fg=wm.palette["text"], highlightbackground=wm.palette["cyan"])

        def _dw_focus_out(_e):
            if not dw_cmd_var.get().strip():
                dw_cmd_var.set("comando rapido + Enter...")
                dw_cmd_entry.configure(fg=wm.palette["muted"], highlightbackground=wm.palette["border_inactive"])

        def _dw_exec(_e=None):
            c = dw_cmd_var.get().strip()
            if c and c != "comando rapido + Enter...":
                dw_cmd_var.set("")
                open_terminal(c)

        dw_cmd_entry.bind("<FocusIn>", _dw_focus_in)
        dw_cmd_entry.bind("<FocusOut>", _dw_focus_out)
        dw_cmd_entry.bind("<Return>", _dw_exec)
        attach_clipboard_menu(dw_cmd_entry, readonly=False)

        dw_btn_row = tk.Frame(desk_widget, bg=PALETTE["surface"], padx=12, pady=6)
        dw_btn_row.pack(fill=tk.X)

        def position_desktop_widget():
            if not ui_state["show_widget"]:
                desk_widget.place_forget()
                return
            aw, _ = wm.workspace_size()
            desk_widget.place(x=max(160, aw - 282), y=16, width=262)
            tk.Misc.lower(desk_widget)
            tk.Misc.lower(wallpaper)

        def sync_topbar_active_title():
            try:
                fw = wm.focused_window()
                if fw is not None and fw.is_visible_in_current_workspace():
                    root.title("%s - %s v%s" % (fw.title, self.config.system_name, self.config.version))
                else:
                    root.title("%s v%s // Onix AI-Native Desktop" % (self.config.system_name, self.config.version))
            except Exception:
                pass

        def draw_wallpaper(_event=None):
            p = wm.palette
            wallpaper.configure(bg=p["desktop"])
            wallpaper.delete("all")
            w = max(920, workspace.winfo_width())
            h = max(540, workspace.winfo_height())

            bands = 32
            top_c = p.get("desktop_top", p["desktop"])
            bot_c = p.get("desktop_bottom", p["desktop"])
            bh = (h / float(bands)) + 1.0
            for i in range(bands):
                col = _lerp_color(top_c, bot_c, i / float(bands - 1))
                wallpaper.create_rectangle(0, int(i * bh), w, int((i + 1) * bh) + 1, fill=col, outline="")

            if ui_state["show_grid"]:
                step = 48
                dot_c = p["desktop_grid"]
                for gx in range(24, w, step):
                    for gy in range(24, h, step):
                        wallpaper.create_rectangle(gx, gy, gx + 1, gy + 1, fill=dot_c, outline="")

            # Papel de parede exclusivo Onix OS: feixes de luz + Prisma Hexagonal Neural
            px = int(w * 0.62)
            py = int(h * 0.46)
            ray_col = _lerp_color(p["desktop_top"], p["border_active"], 0.22)
            ray_col2 = _lerp_color(p["desktop_top"], p["cyan"], 0.30)
            wallpaper.create_polygon(px - 220, py - 140, w, 0, w, int(h * 0.55), px - 60, py + 40, fill=ray_col, outline="")
            wallpaper.create_polygon(px - 120, py - 60, w, int(h * 0.18), w, h, px - 180, py + 150, fill=ray_col2, outline="")

            # Emblema geometrico exclusivo Onix Prism (hexagono facetado + anel orbital + nucleo)
            hex_fill = _lerp_color(p["desktop"], p["border_active"], 0.45)
            hex_inner = _lerp_color(p["desktop"], p["cyan"], 0.25)
            q_hi = p["cyan"]
            wallpaper.create_oval(px - 126, py - 126, px + 126, py + 126, outline=_lerp_color(p["desktop"], q_hi, 0.32), width=1)
            wallpaper.create_polygon(
                px, py - 108,
                px + 94, py - 54,
                px + 94, py + 54,
                px, py + 108,
                px - 94, py + 54,
                px - 94, py - 54,
                fill=hex_fill,
                outline=q_hi,
                width=2,
            )
            wallpaper.create_polygon(
                px, py - 62,
                px + 54, py - 31,
                px + 54, py + 31,
                px, py + 62,
                px - 54, py + 31,
                px - 54, py - 31,
                fill=hex_inner,
                outline=p["violet"],
                width=1,
            )
            wallpaper.create_line(px, py - 108, px, py, fill=q_hi, width=1)
            wallpaper.create_line(px + 94, py + 54, px, py, fill=q_hi, width=1)
            wallpaper.create_line(px - 94, py + 54, px, py, fill=q_hi, width=1)
            wallpaper.create_oval(px - 10, py - 10, px + 10, py + 10, fill=q_hi, outline=p["text"], width=1)

            wallpaper.create_text(px, py + 148, text="ONIX OS  //  AI-NATIVE ZERO-TRUST", fill=p["muted"], font=("Segoe UI", 9, "bold"))

            position_desktop_widget()
            sync_topbar_active_title()

        workspace.bind("<Configure>", draw_wallpaper, add="+")
        wm.on_state_change = draw_wallpaper

        # === NOTIFICACOES TOAST + CENTRAL ===
        def push_toast(title: str, body: str, level: str = "info") -> None:
            ts = time.strftime("%H:%M:%S")
            ui_state["notifications"].append((ts, level, title, body))
            if len(ui_state["notifications"]) > 50:
                ui_state["notifications"] = ui_state["notifications"][-50:]
            notif_btn.configure(
                text="[%d]" % len(ui_state["notifications"]),
                fg=wm.palette["amber"] if level in ("warn", "error") else wm.palette["cyan"],
            )

            if ui_state["toast_frame"] is not None:
                try:
                    ui_state["toast_frame"].destroy()
                except Exception:
                    pass
                ui_state["toast_frame"] = None

            p = wm.palette
            accent = {"ok": p["emerald"], "warn": p["amber"], "error": p["crimson"]}.get(level, p["cyan"])
            tf = tk.Frame(workspace, bg=p["surface"], highlightthickness=1, highlightbackground=accent)
            tk.Frame(tf, bg=accent, width=4).pack(side=tk.LEFT, fill=tk.Y)
            inner = tk.Frame(tf, bg=p["surface"])
            inner.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

            aw, ah = wm.workspace_size()
            tf.place(x=max(12, aw - 344), y=max(12, ah - 90), width=330, height=76)
            tf.lift()
            ui_state["toast_frame"] = tf

            tk.Label(inner, text="%s  (%s)" % (title, ts), bg=p["surface"], fg=accent, font=("Segoe UI", 9, "bold"), anchor="w", padx=10, pady=4).pack(fill=tk.X)
            tk.Label(inner, text=body[:112], bg=p["surface"], fg=p["text"], font=("Segoe UI", 8), anchor="w", justify=tk.LEFT, wraplength=300, padx=10).pack(fill=tk.BOTH, expand=True)

            def _dismiss(target=tf):
                if ui_state["toast_frame"] is target:
                    try:
                        target.destroy()
                    except Exception:
                        pass
                    ui_state["toast_frame"] = None

            root.after(4200, _dismiss)

        def toggle_notif_drawer():
            if ui_state["notif_drawer"] is not None:
                ui_state["notif_drawer"].destroy()
                ui_state["notif_drawer"] = None
                return
            close_popups()
            p = wm.palette
            # Central de Acoes Onix OS (Action Center na borda direita de ponta a ponta)
            drawer = tk.Frame(workspace, bg=p["surface"], highlightthickness=1, highlightbackground=p["border_active"])
            aw, ah = wm.workspace_size()
            drawer.place(x=max(12, aw - 360), y=0, width=360, height=max(320, ah))
            drawer.lift()
            ui_state["notif_drawer"] = drawer

            hdr = tk.Frame(drawer, bg=p["title_active"])
            hdr.pack(fill=tk.X)
            tk.Label(hdr, text="Central de Acoes  //  Onix OS", bg=p["title_active"], fg=p["cyan"], font=("Segoe UI", 9, "bold"), padx=12, pady=9).pack(side=tk.LEFT)
            tk.Button(
                hdr,
                text="Limpar tudo",
                command=lambda: (ui_state["notifications"].clear(), notif_btn.configure(text="[0]", fg=p["text"]), toggle_notif_drawer()),
                bg=p["card"],
                fg=p["muted"],
                font=("Segoe UI", 8),
                relief=tk.FLAT,
                padx=8,
                cursor="hand2",
            ).pack(side=tk.RIGHT, padx=8, pady=6)

            holder, txt = make_scrolled_text(drawer, font=("Consolas", 8), bg=p["win_bg"], readonly=False)
            holder.pack(fill=tk.BOTH, expand=True, padx=8, pady=(8, 4))
            if not ui_state["notifications"]:
                txt.insert(tk.END, "Nenhuma nova notificacao.\n")
            else:
                for ts, lvl, ttl, bdy in reversed(ui_state["notifications"]):
                    txt.insert(tk.END, "[%s] %s (%s)\n  %s\n\n" % (ts, ttl, lvl.upper(), bdy))
            txt.configure(state=tk.DISABLED)

            # Grade 4x2 de Acoes Rapidas na base da Central de Acoes
            qa_box = tk.Frame(drawer, bg=p["surface"], padx=8, pady=8)
            qa_box.pack(fill=tk.X, side=tk.BOTTOM)
            tk.Label(qa_box, text="ACOES RAPIDAS", bg=p["surface"], fg=p["muted"], font=("Segoe UI", 7, "bold")).pack(anchor="w", pady=(0, 4))
            qa_grid = tk.Frame(qa_box, bg=p["surface"])
            qa_grid.pack(fill=tk.X)
            qa_items = [
                ("Kali Undercover", lambda: (apply_desktop_theme("onix_dark" if wm.theme_name == "kali" else "kali"), close_popups())),
                ("Alto Contraste", lambda: (apply_desktop_theme("contrast" if wm.theme_name != "contrast" else "onix_dark"), close_popups())),
                ("Grade HUD", lambda: (ui_state.__setitem__("show_grid", not ui_state["show_grid"]), draw_wallpaper())),
                ("Telemetria", lambda: (ui_state.__setitem__("show_widget", not ui_state["show_widget"]), position_desktop_widget())),
                ("System Doctor", lambda: (close_popups(), open_terminal("sistema doctor"))),
                ("Kali SecOps Lab", lambda: launch_app("kali")),
                ("Firewall L7", lambda: (close_popups(), open_terminal("fwl7"))),
                ("Configuracoes", lambda: launch_app("settings")),
            ]
            for idx_q, (ql, qfn) in enumerate(qa_items):
                qr, qc = divmod(idx_q, 2)
                tk.Button(
                    qa_grid,
                    text=ql,
                    command=qfn,
                    bg=p["card"],
                    fg=p["text"],
                    activebackground=p["border_active"],
                    activeforeground="#FFFFFF",
                    font=("Segoe UI", 8, "bold"),
                    relief=tk.FLAT,
                    pady=8,
                    cursor="hand2",
                ).grid(row=qr, column=qc, sticky="nsew", padx=3, pady=3)
                qa_grid.columnconfigure(qc, weight=1)

        notif_btn.configure(command=toggle_notif_drawer)

        # === INFRAESTRUTURA ZERO-TRUST ===
        def modal_confirm(action) -> bool:
            desc = action.description or "%s.%s" % (action.agent, action.verb)
            prompt_msg = "O sistema exige autorizacao explicita para executar:\n\n%s\n\nPermitir?" % desc
            # Protecao anti-deadlock: se chamado na main thread, pergunta diretamente sem done.wait()
            if threading.current_thread() is threading.main_thread():
                try:
                    if not root.winfo_exists():
                        return False
                    return bool(
                        messagebox.askyesno(
                            "Confirmacao Humana - Onix OS Zero-Trust",
                            prompt_msg,
                            parent=root,
                        )
                    )
                except tk.TclError:
                    return False

            done = threading.Event()
            holder = [False]

            def _ask():
                try:
                    if root.winfo_exists():
                        holder[0] = bool(
                            messagebox.askyesno(
                                "Confirmacao Humana - Onix OS Zero-Trust",
                                prompt_msg,
                                parent=root,
                            )
                        )
                except tk.TclError:
                    holder[0] = False
                finally:
                    done.set()

            try:
                if not root.winfo_exists():
                    return False
                root.after(0, _ask)
            except tk.TclError:
                return False
            done.wait(timeout=120.0)
            return holder[0]

        def refresh_tray() -> None:
            try:
                if not root.winfo_exists():
                    return
                audit = self.router.audit_log
                if audit is not None:
                    ok, total, _ = audit.verify_chain()
                    audit_badge.configure(
                        text="SHA-256: %s (%d)" % ("OK" if ok else "ALERTA", total),
                        fg=wm.palette["emerald"] if ok else wm.palette["crimson"],
                    )
                    dw_sec_lbl.configure(
                        text="DOM: %s | %d Agentes | SHA-256 %s" % (dom_meta["label"], len(self.router.agents), "OK" if ok else "ALERTA"),
                        fg=wm.palette["emerald"] if ok else wm.palette["crimson"],
                    )
            except tk.TclError:
                pass

        def set_busy(is_busy: bool) -> None:
            try:
                if not root.winfo_exists():
                    return
                busy_badge.configure(
                    text="~" if is_busy else "*",
                    fg=wm.palette["amber"] if is_busy else wm.palette["emerald"],
                )
            except tk.TclError:
                pass

        def run_action_async(agent_name: str, verb: str, args: dict, desc: str, on_done) -> None:
            set_busy(True)

            def _worker():
                try:
                    intent = Intent(
                        raw_input="%s.%s" % (agent_name, verb),
                        reply="",
                        actions=[Action(agent_name, verb, args, description=desc)],
                    )
                    out = self.router.execute(intent, confirm_fn=modal_confirm)
                except Exception as exc:
                    out = "[ERRO] %s: %s" % (type(exc).__name__, exc)

                def _finish():
                    try:
                        if not root.winfo_exists():
                            return
                        set_busy(False)
                        refresh_tray()
                        if "[NEGADO]" in out:
                            push_toast("Zero-Trust: Acao Negada", out.splitlines()[0], "error")
                        elif "[INTRUSAO]" in out or "[ALERTA" in out:
                            push_toast("Alerta de Seguranca", out.splitlines()[0], "warn")
                        on_done(out)
                    except tk.TclError:
                        pass

                try:
                    root.after(0, _finish)
                except tk.TclError:
                    pass

            threading.Thread(target=_worker, daemon=True).start()

        def setup_text_tags(text_widget) -> None:
            p = wm.palette
            text_widget.tag_configure("cyan", foreground=p["cyan"])
            text_widget.tag_configure("violet", foreground=p["violet"])
            text_widget.tag_configure("emerald", foreground=p["emerald"])
            text_widget.tag_configure("amber", foreground=p["amber"])
            text_widget.tag_configure("crimson", foreground=p["crimson"])
            text_widget.tag_configure("muted", foreground=p["muted"])

        def insert_colored(text_widget, content: str, default_tag: str = "", clear: bool = False) -> None:
            try:
                if not text_widget.winfo_exists():
                    return
                text_widget.configure(state=tk.NORMAL)
                if clear:
                    text_widget.delete("1.0", tk.END)
                for line in (content or "").splitlines(True):
                    up = line.upper()
                    tag = default_tag
                    if any(t in up for t in ("[ERRO]", "[NEGADO]", "[INTRUSAO]", "[ALERTA", "[RISCO]", "CRITICO", "[ISOLADO]")):
                        tag = "crimson"
                    elif any(t in up for t in ("[OK]", "HEALTHY", "MUITO FORTE", "FORTE", "EXCELENTE")):
                        tag = "emerald"
                    elif any(t in up for t in ("[AVISO]", "[DRY-RUN]", "[CANCELADO]", "[SIMULACAO]")):
                        tag = "amber"
                    elif line.startswith(("[ONIX", "[TEMPLATE", "===", "onix>")):
                        tag = "cyan"
                    if tag:
                        text_widget.insert(tk.END, line, tag)
                    else:
                        text_widget.insert(tk.END, line)
                text_widget.see(tk.END)
                text_widget.configure(state=tk.DISABLED)
            except tk.TclError:
                pass

        def draw_mini_bar(cv, pct: int):
            try:
                if not cv.winfo_exists():
                    return
                pct = max(0, min(100, int(pct)))
                color = wm.palette["crimson"] if pct >= 85 else (wm.palette["amber"] if pct >= 65 else wm.palette["emerald"])
                cv.delete("all")
                w = max(120, cv.winfo_width() or 210)
                cv.create_rectangle(0, 0, int(w * pct / 100.0), 12, fill=color, outline="")
            except tk.TclError:
                pass

        def draw_radial_gauge(cv, pct: int, title_txt: str, accent_override: str = ""):
            try:
                if not cv.winfo_exists():
                    return
                pct = max(0, min(100, int(pct)))
                p = wm.palette
                color = accent_override or (p["crimson"] if pct >= 85 else (p["amber"] if pct >= 65 else p["cyan"]))
                cv.configure(bg=p["surface"])
                cv.delete("all")
                cx, cy, r = 54, 46, 32
                cv.create_oval(cx - r, cy - r, cx + r, cy + r, outline=p["card"], width=6)
                extent = -(pct / 100.0) * 359.5
                if pct > 0:
                    cv.create_arc(cx - r, cy - r, cx + r, cy + r, start=90, extent=extent, style=tk.ARC, outline=color, width=6)
                cv.create_text(cx, cy - 3, text="%d%%" % pct, fill=p["text"], font=("Consolas", 11, "bold"))
                cv.create_text(cx, cy + 13, text=title_txt, fill=p["muted"], font=("Segoe UI", 7, "bold"))
            except tk.TclError:
                pass

        def refresh_desktop_widget():
            dst = get_disk_stats(getattr(self.config, "workdir", "") or os.getcwd())
            dpct = int(dst["pct"]) if dst["ok"] else 0
            if dst["ok"]:
                used_g = dst["used_bytes"] / (1024.0 ** 3)
                tot_g = dst["total_bytes"] / (1024.0 ** 3)
                free_g = dst["free_bytes"] / (1024.0 ** 3)
                dw_disk_lbl.configure(text="DISCO: %.1f/%.0f GB (%d%% | %.1f GB liv)" % (used_g, tot_g, dpct, free_g))
                draw_radial_gauge(dw_disk_cv, dpct, "DISCO", wm.palette["violet"] if dpct < 80 else wm.palette["crimson"])
            else:
                draw_radial_gauge(dw_disk_cv, 0, "DISCO")

            mst = get_memory_stats()
            rpct = int(mst["pct"]) if mst["ok"] else 0
            if mst["ok"]:
                ru_g = mst["used_bytes"] / (1024.0 ** 3)
                rt_g = mst["total_bytes"] / (1024.0 ** 3)
                dw_ram_lbl.configure(text="RAM: %.1f/%.1f GB (%d%% em uso)" % (ru_g, rt_g, rpct))
            else:
                dw_ram_lbl.configure(text="RAM: indisponivel")
            draw_radial_gauge(dw_ram_cv, rpct, "RAM")
            try:
                if sys_tray_lbl.winfo_exists():
                    sys_tray_lbl.configure(
                        text="RAM %d%% | DSK %d%%" % (rpct, dpct),
                        fg=wm.palette["crimson"] if max(rpct, dpct) >= 85 else (wm.palette["amber"] if max(rpct, dpct) >= 70 else wm.palette["cyan"]),
                    )
            except tk.TclError:
                pass

        # =====================================================================
        # APP 1: TERMINAL ONIX (COM COPIAR SAIDA / COLAR COMANDO)
        # =====================================================================
        def open_terminal(initial_cmd: str = ""):
            win = wm.open_window("Terminal Onix", icon_tag="TERM", width=820, height=510, singleton_key="app_terminal")
            if getattr(win, "_initialized", False):
                if initial_cmd and hasattr(win, "_run_cmd"):
                    win._run_cmd(initial_cmd)
                return win
            win._initialized = True
            p = wm.palette

            bar = tk.Frame(win.content, bg=p["surface"], height=36)
            bar.pack(fill=tk.X, side=tk.TOP)

            tk.Label(bar, text="Modo:", bg=p["surface"], fg=p["muted"], font=("Segoe UI", 8)).pack(side=tk.LEFT, padx=(10, 4), pady=6)
            mode_var = tk.StringVar(value=self.prompt_engine.mode)
            mode_cb = ttk.Combobox(bar, textvariable=mode_var, values=sorted(PROMPT_MODES), state="readonly", width=10)
            mode_cb.pack(side=tk.LEFT, pady=6)

            dry_var = tk.BooleanVar(value=bool(self.router.dry_run))
            tk.Checkbutton(bar, text="Dry-Run", variable=dry_var, bg=p["surface"], fg=p["amber"], selectcolor=p["card"], activebackground=p["surface"], font=("Segoe UI", 8, "bold")).pack(side=tk.LEFT, padx=8)

            out_holder, out_txt = make_scrolled_text(win.content, font=("Consolas", 10), bg="#050912", readonly=True)
            out_holder.pack(fill=tk.BOTH, expand=True, padx=6, pady=(6, 4))

            inp_bar = tk.Frame(win.content, bg=p["win_bg"])
            inp_bar.pack(fill=tk.X, padx=6, pady=(0, 6))
            tk.Label(inp_bar, text="onix>", bg=p["win_bg"], fg=p["cyan"], font=("Consolas", 10, "bold")).pack(side=tk.LEFT, padx=(4, 6))
            cmd_var = tk.StringVar()
            entry = tk.Entry(
                inp_bar,
                textvariable=cmd_var,
                bg=p["card"],
                fg=p["text"],
                insertbackground=p["cyan"],
                font=("Consolas", 10),
                relief=tk.FLAT,
                highlightthickness=1,
                highlightbackground=p["cyan"],
            )
            entry.pack(side=tk.LEFT, fill=tk.X, expand=True, ipady=5)
            attach_clipboard_menu(entry, readonly=False)

            mode_cb.bind("<<ComboboxSelected>>", lambda _e: insert_colored(out_txt, self.prompt_engine.set_mode(mode_var.get()) + "\n", "cyan"))

            def exec_line(raw: str):
                line = (raw or "").strip()
                if not line:
                    return
                disp = "%s [REDIGIDO]" % line.split()[0] if is_sensitive_command(line) else line
                self._cmd_history.append(disp)
                self._hist_idx = len(self._cmd_history)
                insert_colored(out_txt, "\nonix> %s\n" % disp, "cyan")

                if line.startswith("/"):
                    parts = line.split(None, 2)
                    c = parts[0].lower()
                    arg = line[len(c):].strip()
                    if c in ("/exit", "/sair", "/quit"):
                        win.close()
                        return
                    if c == "/help":
                        insert_colored(out_txt, self.help_system.search(arg, active_mode=self.prompt_engine.mode) + "\n")
                    elif c in ("/guide", "/guia"):
                        insert_colored(out_txt, self.help_system.guide(arg) + "\n")
                    elif c == "/tour":
                        insert_colored(out_txt, self.help_system.tour() + "\n")
                    elif c == "/agents":
                        for name, ag in sorted(self.router.agents.items()):
                            insert_colored(out_txt, "  %-9s %s\n" % (name, ", ".join(sorted(ag.capabilities))))
                    elif c == "/health":
                        insert_colored(out_txt, self.router.supervisor.report(self.router.agents.keys()) + "\n")
                    elif c == "/templates":
                        insert_colored(out_txt, self.prompt_engine.list_templates() + "\n")
                    elif c == "/audit" and self.router.audit_log:
                        ok, _, msg = self.router.audit_log.verify_chain()
                        insert_colored(out_txt, "[%s] %s\n" % ("OK" if ok else "ALERTA", msg))
                    else:
                        insert_colored(out_txt, "Comando interno desconhecido: %s (use /help)\n" % c, "amber")
                    refresh_tray()
                    return

                set_busy(True)
                win.set_status("Executando: %s" % disp[:48])

                def _worker():
                    prev_dry = self.router.dry_run
                    try:
                        self.router.dry_run = bool(dry_var.get())
                        resolved = self.prompt_engine.resolve_history(line)
                        self.prompt_engine.record(resolved)
                        intent = self.prompt_engine.interpret(self.core, resolved)
                        if intent.reply and intent.actions:
                            root.after(0, lambda r=intent.reply: insert_colored(out_txt, r + "\n", "cyan"))
                        result = self.router.execute(intent, confirm_fn=modal_confirm)
                        if result:
                            root.after(0, lambda res=result: insert_colored(out_txt, res + "\n"))
                            if "[NEGADO]" in result:
                                root.after(0, lambda res=result: push_toast("Zero-Trust: Acao Negada", res.splitlines()[0], "error"))
                    except Exception as exc:
                        err = "[ERRO] %s: %s\n" % (type(exc).__name__, exc)
                        root.after(0, lambda e=err: insert_colored(out_txt, e, "crimson"))
                    finally:
                        self.router.dry_run = prev_dry
                        root.after(0, lambda: (set_busy(False), refresh_tray(), win.set_status("Pronto")))

                threading.Thread(target=_worker, daemon=True).start()

            win._run_cmd = exec_line

            def on_sub(_e=None):
                t = cmd_var.get()
                cmd_var.set("")
                exec_line(t)

            def on_up(_e):
                if self._cmd_history and self._hist_idx > 0:
                    self._hist_idx -= 1
                    cmd_var.set(self._cmd_history[self._hist_idx])
                    entry.icursor(tk.END)
                return "break"

            def on_down(_e):
                if self._cmd_history and self._hist_idx < len(self._cmd_history) - 1:
                    self._hist_idx += 1
                    cmd_var.set(self._cmd_history[self._hist_idx])
                    entry.icursor(tk.END)
                else:
                    self._hist_idx = len(self._cmd_history)
                    cmd_var.set("")
                return "break"

            entry.bind("<Return>", on_sub)
            entry.bind("<Up>", on_up)
            entry.bind("<Down>", on_down)

            tk.Button(inp_bar, text="Colar", command=lambda: text_paste(entry), bg=p["card"], fg=p["text"], font=("Segoe UI", 8), relief=tk.FLAT, padx=9, cursor="hand2").pack(side=tk.LEFT, padx=(6, 2))
            tk.Button(inp_bar, text="Executar", command=on_sub, bg=p["cyan"], fg="#060A14", font=("Segoe UI", 9, "bold"), relief=tk.FLAT, padx=14, cursor="hand2").pack(side=tk.LEFT, padx=(2, 4))

            def copy_terminal_out():
                if text_copy(out_txt):
                    win.set_status("Texto copiado para a Area de Transferencia")

            for q_lbl, q_fn in (
                ("Limpar", lambda: insert_colored(out_txt, "", clear=True)),
                ("Copiar Saida", copy_terminal_out),
                ("Relatorio", lambda: exec_line("relatorio")),
                ("@auditoria-so", lambda: exec_line("@auditoria-so")),
            ):
                tk.Button(bar, text=q_lbl, command=q_fn, bg=p["card"], fg=p["text"], font=("Segoe UI", 8), relief=tk.FLAT, padx=8, pady=3, cursor="hand2").pack(side=tk.RIGHT, padx=2, pady=5)

            insert_colored(
                out_txt,
                "============================================================\n"
                "  ONIX OS v%s - Terminal Zero-Trust\n"
                "  Copiar/Colar/Recortar ativos (Ctrl+C/X/V ou botao direito)\n"
                "============================================================\n" % self.config.version,
                "cyan",
            )
            entry.focus_set()
            if initial_cmd:
                exec_line(initial_cmd)
            return win

        # =====================================================================
        # APP 2: EXPLORADOR DE ARQUIVOS (COPIAR / RECORTAR / COLAR ARQUIVOS)
        # =====================================================================
        def open_file_explorer(start_path: str = ""):
            win = wm.open_window("Explorador de Arquivos", icon_tag="ARQ", width=950, height=550, singleton_key="app_files")
            if getattr(win, "_initialized", False):
                return win
            win._initialized = True
            p = wm.palette

            install_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
            raw_base = os.path.abspath(start_path or self.config.workdir or os.getcwd())
            base_root = raw_base if os.path.isdir(raw_base) else (install_root if os.path.isdir(install_root) else os.path.expanduser("~"))
            cur_dir = {"path": base_root}

            nav = tk.Frame(win.content, bg=p["surface"], height=38)
            nav.pack(fill=tk.X, side=tk.TOP)
            path_var = tk.StringVar(value=base_root)

            # Barra de acoes de Clipboard de Arquivos (Copiar / Recortar / Colar)
            clip_bar = tk.Frame(win.content, bg=p["card"], height=32)
            clip_bar.pack(fill=tk.X, side=tk.TOP)
            clip_status_lbl = tk.Label(clip_bar, text="Clipboard: vazio", bg=p["card"], fg=p["muted"], font=("Consolas", 8), padx=10)
            clip_status_lbl.pack(side=tk.RIGHT)

            body = tk.Frame(win.content, bg=p["win_bg"])
            body.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)

            places = tk.Frame(body, bg=p["surface"], width=150)
            places.pack(side=tk.LEFT, fill=tk.Y, padx=(0, 6))
            places.pack_propagate(False)
            tk.Label(places, text="LOCAIS RAPIDOS", bg=p["surface"], fg=p["amber"], font=("Segoe UI", 8, "bold"), padx=10, pady=8).pack(anchor="w")

            pane = tk.PanedWindow(body, orient=tk.HORIZONTAL, bg=p["border_inactive"], sashwidth=4)
            pane.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)

            left_box = tk.Frame(pane, bg=p["card"])
            right_box = tk.Frame(pane, bg="#050912")
            pane.add(left_box, width=430)
            pane.add(right_box)

            tree_sb = ttk.Scrollbar(left_box, orient=tk.VERTICAL, style="Onix.Vertical.TScrollbar")
            tree_sb.pack(side=tk.RIGHT, fill=tk.Y)
            tree = ttk.Treeview(left_box, columns=("tipo", "tamanho"), show="tree headings", style="Onix.Treeview", yscrollcommand=tree_sb.set)
            tree_sb.configure(command=tree.yview)
            tree.heading("#0", text="Nome", anchor="w")
            tree.heading("tipo", text="Tipo", anchor="w")
            tree.heading("tamanho", text="Tamanho", anchor="e")
            tree.column("#0", width=230, stretch=True)
            tree.column("tipo", width=65, anchor="w")
            tree.column("tamanho", width=85, anchor="e")
            tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

            prev_bar = tk.Frame(right_box, bg=p["surface"])
            prev_bar.pack(fill=tk.X)
            prev_title = tk.Label(prev_bar, text="Pre-visualizacao & SHA-256", bg=p["surface"], fg=p["cyan"], font=("Segoe UI", 8, "bold"), padx=10, pady=5)
            prev_title.pack(side=tk.LEFT)

            selected_item = {"kind": "", "path": ""}

            tk.Button(
                prev_bar,
                text="Abrir no Editor",
                command=lambda: open_editor(selected_item["path"]) if selected_item["kind"] == "file" else None,
                bg=p["card"],
                fg=p["text"],
                font=("Segoe UI", 8),
                relief=tk.FLAT,
                padx=8,
                cursor="hand2",
            ).pack(side=tk.RIGHT, padx=6, pady=3)

            prev_holder, preview = make_scrolled_text(right_box, font=("Consolas", 9), bg="#050912", readonly=True)
            prev_holder.pack(fill=tk.BOTH, expand=True)

            item_map = {}

            def _tree_alive() -> bool:
                try:
                    return (not win._closed) and bool(tree.winfo_exists())
                except tk.TclError:
                    return False

            def sync_file_clip_ui():
                update_clip_badge()
                try:
                    if win._closed or not clip_status_lbl.winfo_exists():
                        return
                    m = ui_state["file_clipboard"]["mode"]
                    fp = ui_state["file_clipboard"]["path"]
                    if m and fp:
                        tag = "COPIAR" if m == "copy" else "RECORTAR"
                        clip_status_lbl.configure(
                            text="[%s] %s" % (tag, os.path.basename(fp)),
                            fg=wm.palette["amber"] if m == "cut" else wm.palette["cyan"],
                        )
                    else:
                        clip_status_lbl.configure(text="Clipboard: vazio", fg=wm.palette["muted"])
                except tk.TclError:
                    pass

            def load_dir(target: str):
                if not _tree_alive():
                    return
                abs_t = os.path.abspath(os.path.expanduser(target or "."))
                win.set_status("Listando %s..." % abs_t)

                def _on_list(out: str):
                    if not _tree_alive():
                        return
                    if out.startswith(("[ERRO]", "[NEGADO]")):
                        insert_colored(preview, out + "\n", "crimson", clear=True)
                        win.set_status("Acesso negado ou invalido")
                        return
                    cur_dir["path"] = abs_t
                    path_var.set(abs_t)
                    try:
                        for iid in tree.get_children():
                            tree.delete(iid)
                        item_map.clear()
                        for raw_ln in out.splitlines()[1:]:
                            s = raw_ln.strip()
                            if s.startswith("[DIR]"):
                                dname = s[5:].strip()
                                iid = tree.insert("", tk.END, text="[+] " + dname, values=("Pasta", "-"))
                                item_map[iid] = ("dir", os.path.join(abs_t, dname))
                            elif raw_ln.startswith("  ") and not s.startswith("...") and not s.endswith("arquivo(s)"):
                                fname = raw_ln[2:42].strip()
                                size_col = raw_ln[42:53].strip()
                                if fname:
                                    iid = tree.insert("", tk.END, text="    " + fname, values=("Arquivo", size_col))
                                    item_map[iid] = ("file", os.path.join(abs_t, fname))
                        win.set_status("%d item(ns) em %s" % (len(item_map), abs_t))
                    except tk.TclError:
                        pass

                run_action_async("files", "list", {"path": abs_t}, "listar %s" % abs_t, _on_list)

            def _safe_tree_selection():
                if not _tree_alive():
                    return ()
                try:
                    return tree.selection()
                except tk.TclError:
                    return ()

            def do_copy_item():
                sel = _safe_tree_selection()
                if not sel or sel[0] not in item_map:
                    win.set_status("Selecione um arquivo ou pasta para copiar")
                    return
                _, full = item_map[sel[0]]
                ui_state["file_clipboard"] = {"mode": "copy", "path": full}
                sync_file_clip_ui()
                push_toast("Copiar Arquivo", "Pronto para colar: %s" % os.path.basename(full), "info")

            def do_cut_item():
                sel = _safe_tree_selection()
                if not sel or sel[0] not in item_map:
                    win.set_status("Selecione um arquivo ou pasta para recortar")
                    return
                _, full = item_map[sel[0]]
                ui_state["file_clipboard"] = {"mode": "cut", "path": full}
                sync_file_clip_ui()
                push_toast("Recortar Arquivo", "Pronto para mover: %s" % os.path.basename(full), "warn")

            def do_paste_item():
                if not _tree_alive():
                    return
                mode = ui_state["file_clipboard"]["mode"]
                src = ui_state["file_clipboard"]["path"]
                if not mode or not src:
                    win.set_status("Area de transferencia de arquivos vazia")
                    return
                dst_dir = cur_dir["path"]
                verb = "copy" if mode == "copy" else "move"
                action_label = "copiar" if mode == "copy" else "mover (recortar/colar)"

                def _after_paste(out: str):
                    insert_colored(preview, out + "\n", clear=True)
                    if mode == "cut" and not out.startswith(("[ERRO]", "[NEGADO]", "[CANCELADO]")):
                        ui_state["file_clipboard"] = {"mode": "", "path": ""}
                        sync_file_clip_ui()
                    if not out.startswith(("[ERRO]", "[NEGADO]", "[CANCELADO]")):
                        push_toast("Colar Concluido", out, "ok")
                        load_dir(dst_dir)

                run_action_async("files", verb, {"src": src, "dst": dst_dir}, "%s %s para %s" % (action_label, os.path.basename(src), dst_dir), _after_paste)

            def copy_item_path():
                sel = _safe_tree_selection()
                target = item_map[sel[0]][1] if (sel and sel[0] in item_map) else cur_dir["path"]
                root.clipboard_clear()
                root.clipboard_append(target)
                win.set_status("Caminho copiado: %s" % target)

            for clbl, cfn, cfg_fg in (
                ("Copiar (Ctrl+C)", do_copy_item, p["cyan"]),
                ("Recortar (Ctrl+X)", do_cut_item, p["amber"]),
                ("Colar (Ctrl+V)", do_paste_item, p["emerald"]),
                ("Copiar Caminho", copy_item_path, p["text"]),
            ):
                tk.Button(clip_bar, text=clbl, command=cfn, bg=p["surface"], fg=cfg_fg, font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=10, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=3, pady=3)

            def on_select(_evt=None):
                sel = _safe_tree_selection()
                if not sel or sel[0] not in item_map:
                    return
                kind, full = item_map[sel[0]]
                selected_item["kind"] = kind
                selected_item["path"] = full
                if kind == "file":
                    try:
                        if prev_title.winfo_exists():
                            prev_title.configure(text=os.path.basename(full))
                    except tk.TclError:
                        return
                    run_action_async(
                        "files",
                        "stat",
                        {"path": full},
                        "metadados %s" % full,
                        lambda st_out: run_action_async("files", "read", {"path": full}, "ler %s" % full, lambda rd_out: insert_colored(preview, st_out + "\n" + ("-" * 52) + "\n" + rd_out + "\n", clear=True)),
                    )

            def on_dbl_click(_evt=None):
                sel = _safe_tree_selection()
                if not sel or sel[0] not in item_map:
                    return
                kind, full = item_map[sel[0]]
                if kind == "dir":
                    load_dir(full)
                elif full.lower().endswith((".onixdoc", ".docx", ".onixsheet", ".xlsx", ".csv", ".onixdeck", ".pptx")):
                    open_office_suite()
                    push_toast("Onix Office Pro", "Abrindo Onix Office para: %s" % os.path.basename(full), "info")
                else:
                    open_editor(full)

            def on_tree_rclick(event):
                if not _tree_alive():
                    return
                try:
                    iid = tree.identify_row(event.y)
                    if iid:
                        tree.selection_set(iid)
                except tk.TclError:
                    return
                p_cur = wm.palette
                m = tk.Menu(root, tearoff=0, bg=p_cur["surface"], fg=p_cur["text"], activebackground=p_cur["cyan"], activeforeground="#060A14")
                m.add_command(label="Abrir", command=on_dbl_click)
                m.add_separator()
                m.add_command(label="Copiar      (Ctrl+C)", command=do_copy_item)
                m.add_command(label="Recortar    (Ctrl+X)", command=do_cut_item)
                m.add_command(label="Colar aqui  (Ctrl+V)", command=do_paste_item)
                m.add_separator()
                m.add_command(label="Copiar Caminho", command=copy_item_path)
                try:
                    m.tk_popup(event.x_root, event.y_root)
                finally:
                    m.grab_release()

            tree.bind("<<TreeviewSelect>>", on_select)
            tree.bind("<Double-Button-1>", on_dbl_click)
            tree.bind("<Button-3>", on_tree_rclick)
            tree.bind("<Control-c>", lambda _e: (do_copy_item(), "break")[1])
            tree.bind("<Control-C>", lambda _e: (do_copy_item(), "break")[1])
            tree.bind("<Control-x>", lambda _e: (do_cut_item(), "break")[1])
            tree.bind("<Control-X>", lambda _e: (do_cut_item(), "break")[1])
            tree.bind("<Control-v>", lambda _e: (do_paste_item(), "break")[1])
            tree.bind("<Control-V>", lambda _e: (do_paste_item(), "break")[1])

            raw_places = [
                ("Documentos" if base_root != install_root else "Workspace", base_root),
                ("Home (~)", os.path.expanduser("~")),
                ("Onix OS (Raiz)", install_root),
                ("onixos/", os.path.join(install_root, "onixos")),
                ("docs/", os.path.join(install_root, "docs")),
                ("onix-installer/", os.path.join(install_root, "onix-installer")),
                ("native/", os.path.join(install_root, "native")),
                ("web-dashboard/", os.path.join(install_root, "web-dashboard")),
            ]
            seen_places = set()
            for pl_lbl, pl_path in raw_places:
                norm_p = os.path.abspath(pl_path)
                if norm_p in seen_places or not os.path.isdir(norm_p):
                    continue
                seen_places.add(norm_p)
                tk.Button(places, text=pl_lbl, command=lambda tgt=norm_p: load_dir(tgt), bg=p["card"], fg=p["text"], activebackground=p["amber"], activeforeground="#060A14", font=("Segoe UI", 8), anchor="w", relief=tk.FLAT, padx=10, pady=5, cursor="hand2").pack(fill=tk.X, padx=6, pady=2)

            def go_up():
                parent = os.path.dirname(cur_dir["path"])
                if parent:
                    load_dir(parent)

            def do_mkdir():
                name = simpledialog.askstring("Nova Pasta (Confirmacao s/N)", "Nome da nova pasta:", parent=root)
                if not name:
                    return
                new_p = os.path.join(cur_dir["path"], name.strip())
                run_action_async("files", "mkdir", {"path": new_p}, "criar pasta %s" % new_p, lambda out: (insert_colored(preview, out + "\n", clear=True), load_dir(cur_dir["path"])))

            def do_search():
                q = simpledialog.askstring("Buscar Arquivos", "Termo de busca na pasta atual:", parent=root)
                if not q:
                    return
                run_action_async("files", "search", {"query": q.strip(), "path": cur_dir["path"]}, "buscar '%s'" % q.strip(), lambda out: insert_colored(preview, out + "\n", clear=True))

            for lbl, fn in (("..", go_up), ("Atualizar", lambda: load_dir(path_var.get())), ("Buscar", do_search), ("+ Pasta", do_mkdir)):
                tk.Button(nav, text=lbl, command=fn, bg=p["card"], fg=p["text"], font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=9, pady=4, cursor="hand2").pack(side=tk.LEFT, padx=3, pady=5)

            p_entry = tk.Entry(nav, textvariable=path_var, bg=p["card"], fg=p["text"], font=("Consolas", 9), relief=tk.FLAT)
            p_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=6, pady=5, ipady=3)
            p_entry.bind("<Return>", lambda _e: load_dir(path_var.get()))
            attach_clipboard_menu(p_entry, readonly=False)

            sync_file_clip_ui()
            load_dir(base_root)
            return win

        # =====================================================================
        # APP 3: MONITOR DO SISTEMA
        # =====================================================================
        def open_system_monitor():
            win = wm.open_window("Monitor do Sistema & Processos", icon_tag="MON", width=890, height=560, singleton_key="app_monitor")
            if getattr(win, "_initialized", False):
                return win
            win._initialized = True
            p = wm.palette

            top_bar = tk.Frame(win.content, bg=p["surface"])
            top_bar.pack(fill=tk.X)

            auto_var = tk.BooleanVar(value=True)
            tk.Checkbutton(top_bar, text="Auto-Atualizar (5s)", variable=auto_var, bg=p["surface"], fg=p["emerald"], selectcolor=p["card"], activebackground=p["surface"], font=("Segoe UI", 8, "bold")).pack(side=tk.LEFT, padx=10, pady=5)

            gauges = tk.Frame(win.content, bg=p["win_bg"])
            gauges.pack(fill=tk.X, padx=8, pady=(8, 4))

            def make_gauge(parent, title: str):
                box = tk.Frame(parent, bg=p["card"], padx=10, pady=6, highlightthickness=1, highlightbackground=p["border_inactive"])
                box.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=4)
                lbl = tk.Label(box, text="%s: --%%" % title, bg=p["card"], fg=p["text"], font=("Consolas", 8, "bold"), anchor="w")
                lbl.pack(fill=tk.X)
                cv = tk.Canvas(box, height=10, bg="#050912", highlightthickness=0)
                cv.pack(fill=tk.X, pady=(4, 0))
                return lbl, cv

            ram_lbl, ram_cv = make_gauge(gauges, "MEMORIA RAM")
            disk_lbl, disk_cv = make_gauge(gauges, "ARMAZENAMENTO")

            spark_box = tk.Frame(gauges, bg=p["card"], padx=8, pady=4, highlightthickness=1, highlightbackground=p["border_inactive"])
            spark_box.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=4)
            tk.Label(spark_box, text="HISTORICO RAM (TEMPO REAL)", bg=p["card"], fg=p["cyan"], font=("Consolas", 7, "bold"), anchor="w").pack(fill=tk.X)
            ram_spark_cv = tk.Canvas(spark_box, height=28, bg="#050912", highlightthickness=0)
            ram_spark_cv.pack(fill=tk.X, pady=(2, 0))
            ram_history = []

            def draw_ram_sparkline():
                try:
                    if not ram_spark_cv.winfo_exists() or not ram_history:
                        return
                    ram_spark_cv.delete("all")
                    w = max(120, ram_spark_cv.winfo_width() or 180)
                    h = 26
                    pts = ram_history[-24:]
                    if len(pts) == 1:
                        y = h - int((pts[0] / 100.0) * (h - 4)) - 2
                        ram_spark_cv.create_line(2, y, w - 2, y, fill=wm.palette["cyan"], width=2)
                        return
                    step = (w - 6) / float(len(pts) - 1)
                    coords = []
                    for i, val in enumerate(pts):
                        px = 3 + i * step
                        py = h - int((max(0, min(100, val)) / 100.0) * (h - 4)) - 2
                        coords.extend([px, py])
                    col = wm.palette["crimson"] if pts[-1] >= 85 else (wm.palette["amber"] if pts[-1] >= 65 else wm.palette["cyan"])
                    ram_spark_cv.create_line(*coords, fill=col, width=2, smooth=True)
                except tk.TclError:
                    pass

            nb = ttk.Notebook(win.content)
            nb.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)

            def make_tab(title: str):
                f = tk.Frame(nb, bg=p["win_bg"])
                nb.add(f, text=title)
                h, t = make_scrolled_text(f, font=("Consolas", 9), bg="#050912", readonly=True)
                h.pack(fill=tk.BOTH, expand=True)
                return f, h, t

            _, _, txt_sys = make_tab("Sistema")
            f_proc, h_proc, txt_proc = make_tab("Processos")
            _, _, txt_net = make_tab("Rede & Portas")
            _, _, txt_hw = make_tab("Hardware & Discos")
            _, _, txt_l7 = make_tab("Firewall L7 & eBPF")
            _, _, txt_sup = make_tab("Supervisor, SMF & DTrace")

            pbar = tk.Frame(f_proc, bg=p["surface"])
            pbar.pack(fill=tk.X, before=h_proc)
            tk.Label(pbar, text="Filtro:", bg=p["surface"], fg=p["muted"], font=("Segoe UI", 8)).pack(side=tk.LEFT, padx=(8, 4))
            pfilt = tk.StringVar()
            pe = tk.Entry(pbar, textvariable=pfilt, bg=p["card"], fg=p["text"], font=("Consolas", 9), relief=tk.FLAT, width=22)
            pe.pack(side=tk.LEFT, padx=4, pady=5, ipady=2)
            attach_clipboard_menu(pe, readonly=False)

            def refresh_procs():
                run_action_async("process", "list", {"limit": 30, "filter_name": pfilt.get().strip()}, "listar processos", lambda o: insert_colored(txt_proc, o + "\n", clear=True))

            pe.bind("<Return>", lambda _e: refresh_procs())
            tk.Button(pbar, text="Filtrar / Atualizar", command=refresh_procs, bg=p["emerald"], fg="#060A14", font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=10, cursor="hand2").pack(side=tk.LEFT, padx=6)

            def refresh_all():
                if win._closed:
                    return
                win.set_status("Coletando telemetria...")
                dst = get_disk_stats(getattr(self.config, "workdir", "") or os.getcwd())
                if dst["ok"]:
                    dpct = int(dst["pct"])
                    du_g = dst["used_bytes"] / (1024.0 ** 3)
                    dt_g = dst["total_bytes"] / (1024.0 ** 3)
                    df_g = dst["free_bytes"] / (1024.0 ** 3)
                    disk_lbl.configure(text="DISCO: %.1f/%.1f GB (%d%% | %.1f GB livres)" % (du_g, dt_g, dpct, df_g))
                    draw_mini_bar(disk_cv, dpct)

                mst = get_memory_stats()
                if mst["ok"]:
                    rp = int(mst["pct"])
                    ru_g = mst["used_bytes"] / (1024.0 ** 3)
                    rt_g = mst["total_bytes"] / (1024.0 ** 3)
                    ram_lbl.configure(text="MEMORIA RAM: %.1f/%.1f GB (%d%% em uso)" % (ru_g, rt_g, rp))
                    draw_mini_bar(ram_cv, rp)
                    ram_history.append(rp)
                    if len(ram_history) > 30:
                        ram_history.pop(0)
                    draw_ram_sparkline()

                def _on_sys(o1):
                    run_action_async("system", "memory_disk", {}, "memoria e discos", lambda o2: run_action_async("linux", "resources", {}, "recursos", lambda o3: insert_colored(txt_sys, o1 + "\n\n" + o2 + "\n\n" + o3 + "\n", clear=True)))

                run_action_async("system", "info", {}, "telemetria sistema", _on_sys)
                refresh_procs()
                run_action_async("process", "ports_map", {}, "portas/PID", lambda o1: run_action_async("network", "firewall_status", {}, "firewall", lambda o2: run_action_async("network", "vpn_wifi", {}, "VPN/Wi-Fi", lambda o3: run_action_async("network", "interfaces", {}, "interfaces", lambda o4: insert_colored(txt_net, o2 + "\n\n" + o3 + "\n\n" + o1 + "\n\n" + o4 + "\n", clear=True)))))
                run_action_async("hardware", "inventory", {}, "inventario", lambda o1: run_action_async("hardware", "storage_health", {}, "discos", lambda o2: run_action_async("hardware", "power_status", {}, "energia", lambda o3: run_action_async("hardware", "media_bt", {}, "audio/BT", lambda o4: run_action_async("hardware", "usb_audit", {}, "USB", lambda o5: insert_colored(txt_hw, o1 + "\n\n" + o2 + "\n\n" + o3 + "\n\n" + o4 + "\n\n" + o5 + "\n", clear=True))))))
                run_action_async("network", "l7_status", {}, "firewall L7", lambda o1: run_action_async("defense", "runtime_watch", {}, "eBPF watch", lambda o2: insert_colored(txt_l7, o1 + "\n\n" + o2 + "\n", clear=True)))
                sup_txt = (
                    self.router.supervisor.report(self.router.agents.keys())
                    + "\n\n"
                    + self.router.smf.format_svcs()
                    + "\n\n=== OpenBSD Pledge / seL4 Caps (Router Vivo) ===\n  "
                    + self.router.pledge_guard.summary()
                    + "\n  "
                    + self.router.cap_broker.summary()
                    + "\n\n=== Ultimos Eventos (EventBus) ===\n"
                )
                for ev in self.router.event_bus.recent(15):
                    sup_txt += "  %s [%-16s] %s\n" % (ev["ts"], ev["topic"], ev["payload"])
                insert_colored(txt_sup, sup_txt, clear=True)
                win.set_status("Atualizado as %s" % time.strftime("%H:%M:%S"))

            tk.Button(top_bar, text="Atualizar Tudo", command=refresh_all, bg=p["emerald"], fg="#060A14", font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=12, pady=4, cursor="hand2").pack(side=tk.RIGHT, padx=8, pady=5)

            def auto_tick():
                if win._closed:
                    return
                if auto_var.get():
                    refresh_all()
                root.after(5000, auto_tick)

            refresh_all()
            root.after(5000, auto_tick)
            return win

        # =====================================================================
        # APP 4: CENTRO DE SEGURANCA & DEFESA
        # =====================================================================
        def open_security_center():
            win = wm.open_window("Centro de Seguranca & Defesa", icon_tag="SEC", width=880, height=550, singleton_key="app_security")
            if getattr(win, "_initialized", False):
                return win
            win._initialized = True
            p = wm.palette

            body = tk.Frame(win.content, bg=p["win_bg"])
            body.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)

            sidebar = tk.Frame(body, bg=p["surface"], width=220)
            sidebar.pack(side=tk.LEFT, fill=tk.Y, padx=(0, 6))
            sidebar.pack_propagate(False)
            tk.Label(sidebar, text="CONTROLES DEFENSIVOS", bg=p["surface"], fg=p["violet"], font=("Segoe UI", 8, "bold"), padx=10, pady=8).pack(anchor="w")

            right_panel = tk.Frame(body, bg=p["win_bg"])
            right_panel.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)

            sec_hdr = tk.Frame(right_panel, bg=p["surface"])
            sec_hdr.pack(fill=tk.X)
            tk.Label(sec_hdr, text="Relatorio & Diagnostico", bg=p["surface"], fg=p["muted"], font=("Segoe UI", 8, "bold"), padx=10, pady=4).pack(side=tk.LEFT)

            out_holder, out_box = make_scrolled_text(right_panel, font=("Consolas", 9), bg="#050912", readonly=True)
            out_holder.pack(fill=tk.BOTH, expand=True)

            tk.Button(
                sec_hdr,
                text="Copiar Relatorio",
                command=lambda: (text_copy(out_box), win.set_status("Relatorio copiado para Area de Transferencia")),
                bg=p["card"],
                fg=p["cyan"],
                font=("Segoe UI", 8, "bold"),
                relief=tk.FLAT,
                padx=10,
                pady=2,
                cursor="hand2",
            ).pack(side=tk.RIGHT, padx=6, pady=3)

            def run_sec(ag, vb, args, title):
                win.set_status("Executando %s..." % title)
                run_action_async(ag, vb, args, title, lambda o: (insert_colored(out_box, "=== %s ===\n%s\n" % (title, o), clear=True), win.set_status("Concluido: %s" % title)))

            def run_prompt_shield():
                sample = simpledialog.askstring("Prompt Shield", "Cole o texto para analise anti-injection / Trojan Source:", parent=root)
                if sample:
                    run_sec("shield", "prompt_shield", {"text": sample}, "Prompt Shield")

            for lbl, fn in (
                ("Relatorio Executivo", lambda: run_sec("defense", "security_report", {"fmt": "text"}, "Relatorio Executivo")),
                ("System Doctor (10 Pilares)", lambda: run_sec("system", "doctor", {}, "System Doctor (10 Pilares)")),
                ("Imutabilidade & Geracoes", lambda: run_sec("system", "immutability_audit", {}, "Imutabilidade A/B")),
                ("Identidade PAM & FIDO2", lambda: run_sec("defense", "identity_audit", {}, "Identidade PAM/FIDO2")),
                ("Telemetria SOC & eBPF", lambda: run_sec("defense", "telemetry_soc", {}, "Telemetria SOC/eBPF")),
                ("Runtime Watch (eBPF)", lambda: run_sec("defense", "runtime_watch", {}, "Runtime Watch eBPF")),
                ("Firewall L7 (Outbound)", lambda: run_sec("network", "l7_status", {}, "Firewall Aplicacional L7")),
                ("Conformidade Frota Ed25519", lambda: run_sec("defense", "fleet_status", {}, "Conformidade Frota")),
                ("Portao FIDO2 / Hardware", lambda: run_sec("defense", "fido2_status", {}, "Portao FIDO2")),
                ("Auditoria TCB (Asterinas)", lambda: run_sec("defense", "tcb_audit", {}, "Auditoria TCB Memory-Safe")),
                ("Atestacao Ed25519 (GrapheneOS)", lambda: run_sec("defense", "attestation", {}, "Atestacao Remota Ed25519")),
                ("Capabilities (seL4)", lambda: run_sec("defense", "cap_status", {}, "CapabilityBroker seL4")),
                ("Ignition JSON (Flatcar)", lambda: run_sec("system", "ignition_template", {}, "Ignition First-Boot")),
                ("Pledge & Unveil (OpenBSD)", lambda: run_sec("defense", "pledge_status", {}, "OpenBSD Pledge/Unveil")),
                ("Veriexec SHA-256 (NetBSD)", lambda: run_sec("defense", "veriexec_audit", {}, "NetBSD Veriexec / SSV")),
                ("SMF & Reincarnator (MINIX)", lambda: run_sec("system", "smf_status", {}, "SMF & Reincarnation Server")),
                ("DTrace Probes (illumos)", lambda: run_sec("system", "dtrace_summary", {}, "DTrace Dynamic Probes")),
                ("Arquitetura Unix / BSD", lambda: run_sec("system", "unix_audit", {}, "Auditoria Unix/BSD")),
                ("Onix IA (16D / 512L)", lambda: run_sec("system", "brain_status", {}, "Onix IA (16D / 512L)")),
                ("Hub Unificado v5.2", lambda: run_sec("system", "hub_status", {"fmt": "text"}, "Hub Unificado v5.2")),
                ("Conformidade NIST/OWASP/ISO", lambda: run_sec("defense", "compliance_audit", {"fmt": "text"}, "Conformidade Internacional")),
                ("Time-Travel Timeline", lambda: run_sec("system", "timeline", {"limit": 15}, "Time-Travel Timeline")),
                ("MCP Zero-Trust Server", lambda: run_sec("system", "mcp_status", {}, "MCP Zero-Trust Server")),
                ("Watchdog & Auto-Cura", lambda: run_sec("system", "watchdog", {"auto_heal": True}, "SystemWatchdog")),
                ("Ecossistema 20 Ferramentas", lambda: run_sec("system", "ecosystem_status", {}, "Ecossistema 20 Ferramentas")),
                ("Portabilidade Multi-SO", lambda: run_sec("system", "platform_compat", {}, "Portabilidade Universal")),
                ("Trivy Supply-Chain", lambda: run_sec("defense", "trivy_audit", {}, "Auditoria Trivy")),
                ("DNS DoH/DoT & KillSwitch", lambda: run_sec("network", "dns_doh", {}, "DNS Criptografado")),
                ("Dominio Gaming / GPU", lambda: run_sec("hardware", "gaming_check", {}, "Dominio Gaming/GPU")),
                ("Exportar OpenTelemetry", lambda: run_sec("defense", "otel_export", {"limit": 15}, "OpenTelemetry JSON")),
                ("SBOM Assinado (SHA-256)", lambda: run_sec("defense", "sbom", {}, "SBOM Criptografico")),
                ("Isolamento de Kernel", lambda: run_sec("linux", "isolation_audit", {}, "Isolamento de Kernel")),
                ("Conteineres & MicroVMs", lambda: run_sec("linux", "containers_audit", {}, "Conteineres & MicroVMs")),
                ("Snapshot NixOS (SHA-256)", lambda: run_sec("system", "state_snapshot", {}, "Snapshot Declarativo")),
                ("Exportar SIEM CEF", lambda: run_sec("defense", "siem_export", {"limit": 20}, "SIEM CEF")),
                ("Cofre Criptografico", lambda: run_sec("vault", "status", {}, "Cofre Criptografico")),
                ("Audio & Bluetooth", lambda: run_sec("hardware", "media_bt", {}, "Audio & Bluetooth")),
                ("VPN & Wi-Fi", lambda: run_sec("network", "vpn_wifi", {}, "VPN & Wi-Fi")),
                ("Postura & Hardening", lambda: run_sec("defense", "hardening_check", {}, "Postura Defensiva")),
                ("Motores Nativos (FFI)", lambda: run_sec("defense", "native_status", {}, "Motores Poliglotas")),
                ("Hardening de Kernel", lambda: run_sec("linux", "kernel_hardening", {}, "Kernel Hardening")),
                ("Auditoria SHA-256", lambda: run_sec("defense", "audit_verify", {}, "Cadeia SHA-256")),
                ("FIM: Criar Baseline (s/N)", lambda: run_sec("defense", "fim_baseline", {"path": "."}, "FIM Baseline")),
                ("FIM: Verificar Integridade", lambda: run_sec("defense", "fim_verify", {}, "FIM Verificacao")),
                ("Scanner de Segredos", lambda: run_sec("defense", "secret_scan", {"path": "."}, "Scanner de Segredos")),
                ("Escudo: Matriz Ameacas", lambda: run_sec("shield", "threat_matrix", {}, "Matriz de Contra-Medidas")),
                ("Escudo: Persistencia", lambda: run_sec("shield", "persistence_audit", {}, "Auditoria Persistencia")),
                ("Escudo: Verificar Canarios", lambda: run_sec("shield", "canary_check", {}, "Verificacao Canarios")),
                ("Escudo: Prompt Shield...", run_prompt_shield),
            ):
                tk.Button(sidebar, text=lbl, command=fn, bg=p["card"], fg=p["text"], activebackground=p["violet"], activeforeground="#060A14", font=("Segoe UI", 8), anchor="w", relief=tk.FLAT, padx=10, pady=4, cursor="hand2").pack(fill=tk.X, padx=6, pady=2)

            run_sec("defense", "security_report", {"fmt": "text"}, "Relatorio Executivo")
            return win

        # =====================================================================
        # APP 5: BLOCO DE NOTAS SEGURO (BARRA COMPLETA COPIAR / RECORTAR / COLAR)
        # =====================================================================
        def open_editor(file_path: str = ""):
            win = wm.open_window("Bloco de Notas Seguro", icon_tag="EDIT", width=760, height=500)
            p = wm.palette
            bar = tk.Frame(win.content, bg=p["surface"])
            bar.pack(fill=tk.X)

            path_var = tk.StringVar(value=file_path or os.path.join(self.config.workdir, "nota.txt"))
            tk.Label(bar, text="Arquivo:", bg=p["surface"], fg=p["muted"], font=("Segoe UI", 8)).pack(side=tk.LEFT, padx=(10, 4))
            pe = tk.Entry(bar, textvariable=path_var, bg=p["card"], fg=p["text"], font=("Consolas", 9), relief=tk.FLAT)
            pe.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=4, pady=6, ipady=2)
            attach_clipboard_menu(pe, readonly=False)

            edit_bar = tk.Frame(win.content, bg=p["card"])
            edit_bar.pack(fill=tk.X)

            ed_holder, editor = make_scrolled_text(win.content, font=("Consolas", 10), bg="#050912", readonly=False)
            ed_holder.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)

            for elbl, efn, efg in (
                ("Copiar (Ctrl+C)", lambda: (text_copy(editor), win.set_status("Texto copiado")), p["cyan"]),
                ("Recortar (Ctrl+X)", lambda: (text_cut(editor), win.set_status("Texto recortado")), p["amber"]),
                ("Colar (Ctrl+V)", lambda: (text_paste(editor), win.set_status("Texto colado")), p["emerald"]),
                ("Selecionar Tudo (Ctrl+A)", lambda: text_select_all(editor), p["text"]),
            ):
                tk.Button(edit_bar, text=elbl, command=efn, bg=p["surface"], fg=efg, font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=10, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=3, pady=3)

            def do_open():
                fp = path_var.get().strip()
                if not fp:
                    return
                run_action_async("files", "read", {"path": fp}, "ler %s" % fp, lambda out: (editor.delete("1.0", tk.END), editor.insert("1.0", out), win.set_status("Aberto: %s" % fp)))

            def do_save():
                fp = path_var.get().strip()
                if not fp:
                    return
                data = editor.get("1.0", "end-1c")
                run_action_async("files", "write", {"path": fp, "content": data}, "salvar %d caracteres em %s" % (len(data), fp), lambda out: (win.set_status(out), push_toast("Bloco de Notas", out, "ok" if "gravado" in out else "warn")))

            tk.Button(bar, text="Abrir", command=do_open, bg=p["card"], fg=p["text"], font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=10, pady=4, cursor="hand2").pack(side=tk.LEFT, padx=3)
            tk.Button(bar, text="Salvar (s/N)", command=do_save, bg=p["emerald"], fg="#060A14", font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=12, pady=4, cursor="hand2").pack(side=tk.LEFT, padx=(3, 8))

            if file_path:
                do_open()
            return win

        # =====================================================================
        # APP 6: CONFIGURACOES DO SISTEMA & TEMAS AO VIVO
        # =====================================================================
        def redraw_all_icons():
            p = wm.palette
            for cv, tag, card, lbl in ui_state["icon_canvases"]:
                accent = p.get(APP_ACCENT_KEYS.get(tag, "cyan"), p["cyan"])
                card.configure(bg=p["desktop"], highlightbackground=p["desktop"])
                cv.configure(bg=p["desktop"])
                lbl.configure(bg=p["desktop"], fg=p["text"])
                _draw_vector_icon(cv, tag, accent, p["card"], p["text"], size=44)
            for cv, tag, wrap in ui_state["dock_canvases"]:
                accent = p.get(APP_ACCENT_KEYS.get(tag, "cyan"), p["cyan"])
                wrap.configure(bg=p["taskbar"])
                cv.configure(bg=p["taskbar"])
                _draw_vector_icon(cv, tag, accent, p["card"], p["text"], size=32)

        def apply_desktop_theme(tkey: str):
            if tkey not in DESKTOP_THEMES:
                return
            wm.set_theme(tkey)
            p = wm.palette
            root.configure(bg=p["desktop"])
            workspace.configure(bg=p["desktop"])
            taskbar_line.configure(bg=p["border_inactive"])
            taskbar.configure(bg=p["taskbar"])
            draw_onix_start_logo(p["cyan"], p["taskbar"])
            tb_search_box.configure(bg=p["card"], highlightbackground=p["border_inactive"])
            search_btn.configure(bg=p["card"], fg=p["cyan"])
            tb_search_entry.configure(bg=p["card"], fg=p["muted"] if tb_search_var.get() == "Pesquisar no Onix..." else p["text"])
            taskview_btn.configure(bg=p["taskbar"], fg=p["text"])
            ws_bar.configure(bg=p["taskbar"])
            dock_apps_frame.configure(bg=p["taskbar"])
            tb_sep.configure(bg=p["border_inactive"])
            taskbar_wins.configure(bg=p["taskbar"])
            tray.configure(bg=p["taskbar"])
            peek_btn.configure(bg=p["border_inactive"])
            cc_btn.configure(bg=p["taskbar"], fg=p["cyan"])
            cur_dm = SECURITY_DOMAINS.get(active_dom_box["dom"], SECURITY_DOMAINS["work"])
            domain_badge.configure(bg=p["card"], fg=p.get(cur_dm["color_key"], p["cyan"]))
            notif_btn.configure(bg=p["taskbar"], fg=p["cyan"] if ui_state["notifications"] else p["text"])
            audit_badge.configure(bg=p["taskbar"])
            busy_badge.configure(bg=p["taskbar"], fg=p["emerald"])
            sys_tray_lbl.configure(bg=p["taskbar"])
            clock_box.configure(bg=p["taskbar"])
            clock_time_lbl.configure(bg=p["taskbar"], fg=p["text"])
            clock_date_lbl.configure(bg=p["taskbar"], fg=p["muted"])
            update_clip_badge()
            icon_col.configure(bg=p["desktop"])
            desk_widget.configure(bg=p["surface"], highlightbackground=p["border_active"])
            dw_top_accent.configure(bg=p["cyan"])
            dw_hdr.configure(bg=p["surface"])
            dw_time_lbl.configure(bg=p["surface"], fg=p["text"])
            dw_date_lbl.configure(bg=p["surface"], fg=p["cyan"])
            dw_bars.configure(bg=p["surface"])
            dw_ring_row.configure(bg=p["surface"])
            dw_ram_lbl.configure(bg=p["surface"], fg=p["muted"])
            dw_disk_lbl.configure(bg=p["surface"], fg=p["muted"])
            dw_sec_lbl.configure(bg=p["card"])
            dw_prompt_row.configure(bg=p["surface"])
            dw_btn_row.configure(bg=p["surface"])
            apply_ttk_theme()
            redraw_all_icons()
            draw_wallpaper()
            refresh_desktop_widget()
            push_toast("Tema Onix OS", "Tema ativo: %s" % DESKTOP_THEMES[tkey]["name"], "ok")

        def toggle_control_center():
            if ui_state["cc_drawer"] is not None:
                ui_state["cc_drawer"].destroy()
                ui_state["cc_drawer"] = None
                return
            close_popups()
            p = wm.palette
            cc = tk.Frame(workspace, bg=p["surface"], highlightthickness=1, highlightbackground=p["violet"])
            tk.Frame(cc, bg=p["violet"], height=2).pack(fill=tk.X)
            aw, ah = wm.workspace_size()
            cc.place(x=max(12, aw - 332), y=max(12, ah - 372), width=318)
            cc.lift()
            ui_state["cc_drawer"] = cc

            hdr = tk.Frame(cc, bg=p["title_active"], padx=12, pady=8)
            hdr.pack(fill=tk.X)
            tk.Label(hdr, text="CONTROL CENTER // CONCEPT OS", bg=p["title_active"], fg=p["violet"], font=("Segoe UI", 8, "bold")).pack(side=tk.LEFT)
            tk.Label(hdr, text="DOM: %s" % dom_meta["label"], bg=p["card"], fg=p.get(dom_meta["color_key"], p["cyan"]), font=("Consolas", 7, "bold"), padx=6, pady=2).pack(side=tk.RIGHT)

            body = tk.Frame(cc, bg=p["surface"], padx=12, pady=10)
            body.pack(fill=tk.BOTH, expand=True)

            tk.Label(body, text="TEMAS ESPACIAIS (1 CLIQUE)", bg=p["surface"], fg=p["muted"], font=("Segoe UI", 7, "bold")).pack(anchor="w", pady=(0, 6))
            sw_grid = tk.Frame(body, bg=p["surface"])
            sw_grid.pack(fill=tk.X)
            for idx_t, (tk_k, meta) in enumerate(DESKTOP_THEMES.items()):
                r_i, c_i = divmod(idx_t, 3)
                tk.Button(
                    sw_grid,
                    text=tk_k.capitalize(),
                    command=lambda k=tk_k: (apply_desktop_theme(k), close_popups()),
                    bg=meta["card"],
                    fg=meta["cyan"],
                    font=("Segoe UI", 8, "bold"),
                    relief=tk.FLAT,
                    pady=6,
                    highlightthickness=1,
                    highlightbackground=meta["border_active"],
                    cursor="hand2",
                ).grid(row=r_i, column=c_i, sticky="nsew", padx=3, pady=3)
                sw_grid.columnconfigure(c_i, weight=1)

            tk.Label(body, text="CONEXAO & AMBIENTE", bg=p["surface"], fg=p["muted"], font=("Segoe UI", 7, "bold")).pack(anchor="w", pady=(10, 4))
            act_row = tk.Frame(body, bg=p["surface"])
            act_row.pack(fill=tk.X)
            for al, afn in (
                ("Pontos HUD", lambda: (ui_state.__setitem__("show_grid", not ui_state["show_grid"]), draw_wallpaper())),
                ("Telemetria", lambda: (ui_state.__setitem__("show_widget", not ui_state["show_widget"]), position_desktop_widget())),
                ("Edge Snap", lambda: (setattr(wm, "edge_snap_enabled", not wm.edge_snap_enabled), push_toast("Edge Snap", "Ativo: %s" % wm.edge_snap_enabled, "info"))),
            ):
                tk.Button(act_row, text=al, command=afn, bg=p["card"], fg=p["text"], font=("Segoe UI", 8), relief=tk.FLAT, padx=6, pady=5, cursor="hand2").pack(side=tk.LEFT, expand=True, fill=tk.X, padx=2)

            tk.Label(body, text="ACOES RAPIDAS ZERO-TRUST", bg=p["surface"], fg=p["muted"], font=("Segoe UI", 7, "bold")).pack(anchor="w", pady=(10, 4))
            tk.Button(body, text="Executar System Doctor (Ctrl+Shift+D)", command=lambda: (close_popups(), open_terminal("sistema doctor")), bg=p["card"], fg=p["cyan"], font=("Segoe UI", 8, "bold"), relief=tk.FLAT, pady=6, cursor="hand2").pack(fill=tk.X, pady=2)
            tk.Button(body, text="Gerar Snapshot Declarativo (NixOS SHA-256)", command=lambda: (close_popups(), open_terminal("sistema snapshot")), bg=p["card"], fg=p["emerald"], font=("Segoe UI", 8, "bold"), relief=tk.FLAT, pady=6, cursor="hand2").pack(fill=tk.X, pady=2)
            tk.Button(body, text="Abrir Onix Office (Planilha Benchmark SOs)", command=lambda: (close_popups(), launch_app("office")), bg=p["cyan"], fg="#05070E", font=("Segoe UI", 8, "bold"), relief=tk.FLAT, pady=6, cursor="hand2").pack(fill=tk.X, pady=2)

        cc_btn.configure(command=toggle_control_center)

        def open_settings():
            win = wm.open_window("Configuracoes do Sistema", icon_tag="CFG", width=790, height=510, singleton_key="app_settings")
            if getattr(win, "_initialized", False):
                return win
            win._initialized = True
            p = wm.palette

            nb = ttk.Notebook(win.content)
            nb.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)

            tab_app = tk.Frame(nb, bg=p["win_bg"], padx=16, pady=14)
            nb.add(tab_app, text="Aparencia & Janelas")
            tk.Label(tab_app, text="Paleta de Tema Visual (aplicacao imediata):", bg=p["win_bg"], fg=p["cyan"], font=("Segoe UI", 10, "bold")).pack(anchor="w", pady=(0, 10))

            theme_row = tk.Frame(tab_app, bg=p["win_bg"])
            theme_row.pack(fill=tk.X, pady=4)
            for tkey, meta in DESKTOP_THEMES.items():
                tk.Button(theme_row, text=meta["name"], command=lambda k=tkey: apply_desktop_theme(k), bg=meta["card"], fg=meta["cyan"], font=("Segoe UI", 9, "bold"), relief=tk.FLAT, padx=14, pady=9, highlightthickness=1, highlightbackground=meta["border_active"], cursor="hand2").pack(side=tk.LEFT, padx=6)

            grid_var = tk.BooleanVar(value=ui_state["show_grid"])
            snap_var = tk.BooleanVar(value=wm.edge_snap_enabled)
            wid_var = tk.BooleanVar(value=ui_state["show_widget"])

            tk.Checkbutton(tab_app, text="Exibir grade geometrica no papel de parede", variable=grid_var, command=lambda: (ui_state.__setitem__("show_grid", bool(grid_var.get())), draw_wallpaper()), bg=p["win_bg"], fg=p["text"], selectcolor=p["card"], font=("Segoe UI", 9)).pack(anchor="w", pady=(16, 4))
            tk.Checkbutton(tab_app, text="Exibir Widget de Telemetria na Area de Trabalho", variable=wid_var, command=lambda: (ui_state.__setitem__("show_widget", bool(wid_var.get())), position_desktop_widget()), bg=p["win_bg"], fg=p["text"], selectcolor=p["card"], font=("Segoe UI", 9)).pack(anchor="w", pady=4)
            tk.Checkbutton(tab_app, text="Aero/Edge Snap com Ghost Preview ao arrastar para bordas", variable=snap_var, command=lambda: setattr(wm, "edge_snap_enabled", bool(snap_var.get())), bg=p["win_bg"], fg=p["text"], selectcolor=p["card"], font=("Segoe UI", 9)).pack(anchor="w", pady=4)

            lang_row = tk.Frame(tab_app, bg=p["win_bg"])
            lang_row.pack(fill=tk.X, pady=(12, 4))
            tk.Label(lang_row, text="Idioma (i18n):", bg=p["win_bg"], fg=p["cyan"], font=("Segoe UI", 9, "bold")).pack(side=tk.LEFT, padx=(0, 8))
            for lc in ("pt-BR", "en-US", "es-ES"):
                tk.Button(
                    lang_row,
                    text=lc,
                    command=lambda code=lc: (setattr(self.config, "language", code), push_toast("Idioma (i18n)", "Idioma ativo definido para %s" % code, "ok")),
                    bg=p["card"],
                    fg=p["text"],
                    font=("Consolas", 8, "bold"),
                    relief=tk.FLAT,
                    padx=10,
                    pady=4,
                    cursor="hand2",
                ).pack(side=tk.LEFT, padx=4)

            ops_row = tk.Frame(tab_app, bg=p["win_bg"])
            ops_row.pack(fill=tk.X, pady=(10, 4))
            tk.Button(
                ops_row,
                text="Criar Geracao Imutavel A/B (s/N)",
                command=lambda: run_action_async("system", "generation_create", {"label": "desktop"}, "criar geracao imutavel", lambda o: push_toast("Geracoes A/B", o, "ok")),
                bg=p["card"],
                fg=p["emerald"],
                font=("Segoe UI", 8, "bold"),
                relief=tk.FLAT,
                padx=12,
                pady=6,
                cursor="hand2",
            ).pack(side=tk.LEFT, padx=(0, 8))
            tk.Button(
                ops_row,
                text="Listar Geracoes A/B",
                command=lambda: open_terminal("geracoes"),
                bg=p["card"],
                fg=p["cyan"],
                font=("Segoe UI", 8, "bold"),
                relief=tk.FLAT,
                padx=12,
                pady=6,
                cursor="hand2",
            ).pack(side=tk.LEFT)

            hw_row = tk.Frame(tab_app, bg=p["win_bg"])
            hw_row.pack(fill=tk.X, pady=(10, 4))
            tk.Label(hw_row, text="HiDPI / Energia:", bg=p["win_bg"], fg=p["cyan"], font=("Segoe UI", 9, "bold")).pack(side=tk.LEFT, padx=(0, 8))
            for sc_lbl, sc_val in (("100%", 1.0), ("125%", 1.25), ("150%", 1.5)):
                tk.Button(
                    hw_row,
                    text=sc_lbl,
                    command=lambda v=sc_val: (setattr(self.config, "font_scale", v), root.tk.call("tk", "scaling", v * 1.33), push_toast("Acessibilidade HiDPI", "Escala ajustada para %d%%" % int(v * 100), "ok")),
                    bg=p["card"],
                    fg=p["text"],
                    font=("Consolas", 8, "bold"),
                    relief=tk.FLAT,
                    padx=8,
                    pady=4,
                    cursor="hand2",
                ).pack(side=tk.LEFT, padx=3)
            for pm in ("power-saver", "balanced", "performance"):
                tk.Button(
                    hw_row,
                    text=pm,
                    command=lambda m=pm: run_action_async("hardware", "power_profile", {"mode": m}, "perfil energia %s" % m, lambda o: push_toast("Energia", o, "ok")),
                    bg=p["card"],
                    fg=p["amber"],
                    font=("Consolas", 8),
                    relief=tk.FLAT,
                    padx=8,
                    pady=4,
                    cursor="hand2",
                ).pack(side=tk.LEFT, padx=3)

            tab_sec = tk.Frame(nb, bg=p["win_bg"], padx=12, pady=10)
            nb.add(tab_sec, text="Seguranca & Zero-Trust")
            sh, sec_txt = make_scrolled_text(tab_sec, font=("Consolas", 9), bg="#050912", readonly=False)
            sh.pack(fill=tk.BOTH, expand=True)
            pub = self.config.to_public_dict()
            sec_info = [
                "=== Politica Zero-Trust Ativa ===",
                "  Dominio Seguranca : %s (%s)" % (dom_meta["label"], dom_meta["desc"]),
                "  Papel RBAC        : %s" % str(getattr(self.router.policy, "role", pub.get("role", "operator"))).upper(),
                "  Agentes fechados  : %d (%s)" % (len(self.router.agents), ", ".join(sorted(self.router.agents))),
                "  Verbos proibidos  : %s" % ", ".join(sorted(self.router.policy.denied_verbs)),
                "  Bloq. por dominio : %s" % (", ".join(sorted(self.router.policy.domain_denied_verbs)) or "nenhum"),
                "  Confirmacao s/N   : %s" % ", ".join(sorted(self.router.policy.confirm_verbs)),
                "  File Jail ativo   : %s" % ("SIM (%s)" % ", ".join(pub["file_jail_roots"]) if pub["file_jail_enabled"] else "nao (use --jail <pasta>)"),
                "  Trilha SHA-256    : %s" % pub["audit_log_path"],
                "  Endpoint IA       : %s (token=%s)" % (pub["onix_api_url"], "sim" if pub["onix_api_token_set"] else "nao"),
                "",
                "=== Motores Nativos (NativeBridge FFI) ===",
            ]
            for k, v in get_native_bridge().status().items():
                sec_info.append("  %-22s: %s" % (k, v))
            sec_txt.insert("1.0", "\n".join(sec_info))
            sec_txt.configure(state=tk.DISABLED)

            tab_about = tk.Frame(nb, bg=p["win_bg"], padx=12, pady=10)
            nb.add(tab_about, text="Atalhos & Sobre")
            ah, ab_txt = make_scrolled_text(tab_about, font=("Consolas", 9), bg="#050912", readonly=False)
            ah.pack(fill=tk.BOTH, expand=True)
            ab_txt.insert(
                "1.0",
                "ONIX OS v%s - Modern Desktop Environment Zero-Trust\n"
                "Nucleo IA ativo: %s (%s)\n\n"
                "=== Atalhos de Teclado ===\n"
                "  Ctrl + C / X / V / A : Copiar / Recortar / Colar / Selecionar Tudo (Texto & Arquivos)\n"
                "  Ctrl + Shift + V     : Historico da Area de Transferencia (Win+V)\n"
                "  Ctrl + Space         : Busca Rapida / Spotlight\n"
                "  Ctrl + 1 .. 4        : Alternar Area de Trabalho Virtual (1 a 4)\n"
                "  Alt + Setas          : Snap Esquerda / Direita / Maximizar / Restaurar\n"
                "  Ctrl + Tab           : Alternar foco entre janelas\n"
                "  Ctrl + W             : Fechar janela ativa\n"
                "  Ctrl + Shift + T     : Abrir Terminal Onix\n"
                "  Ctrl + Shift + D     : Executar System Doctor\n"
                % (self.config.version, self.core.name, self.origin),
            )
            ab_txt.configure(state=tk.DISABLED)
            return win

        # =====================================================================
        # APP 7: CENTRAL DE AJUDA
        # =====================================================================
        def open_help_window():
            win = wm.open_window("Central de Ajuda & Guias", icon_tag="HELP", width=770, height=500, singleton_key="app_help")
            if getattr(win, "_initialized", False):
                return win
            win._initialized = True
            p = wm.palette

            bar = tk.Frame(win.content, bg=p["surface"])
            bar.pack(fill=tk.X)
            q_var = tk.StringVar()
            tk.Label(bar, text="Buscar:", bg=p["surface"], fg=p["muted"], font=("Segoe UI", 8)).pack(side=tk.LEFT, padx=(10, 4))
            qe = tk.Entry(bar, textvariable=q_var, bg=p["card"], fg=p["text"], font=("Consolas", 9), relief=tk.FLAT)
            qe.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=4, pady=6, ipady=2)
            attach_clipboard_menu(qe, readonly=False)

            hh, txt = make_scrolled_text(win.content, font=("Consolas", 9), bg="#050912", readonly=True)
            hh.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)

            def do_search(_e=None):
                insert_colored(txt, self.help_system.search(q_var.get().strip(), active_mode=self.prompt_engine.mode) + "\n", clear=True)

            qe.bind("<Return>", do_search)
            tk.Button(bar, text="Pesquisar", command=do_search, bg=p["emerald"], fg="#060A14", font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=10, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=3)
            tk.Button(bar, text="Tour", command=lambda: insert_colored(txt, self.help_system.tour() + "\n", clear=True), bg=p["card"], fg=p["text"], font=("Segoe UI", 8), relief=tk.FLAT, padx=8, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=3)
            tk.Button(bar, text="Guia Auditoria", command=lambda: insert_colored(txt, self.help_system.guide("auditoria") + "\n", clear=True), bg=p["card"], fg=p["text"], font=("Segoe UI", 8), relief=tk.FLAT, padx=8, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=(3, 8))

            insert_colored(txt, self.help_system.tour() + "\n", clear=True)
            return win

        # =====================================================================
        # APP 8: ONIX OFFICE SUITE (WRITER + CALC + SLIDES)
        # =====================================================================
        def open_office_suite():
            from onixos.office.gui_app import build_office_suite

            win = wm.open_window("Onix Office Suite (Writer / Calc / Slides)", icon_tag="OFF", width=1060, height=640, singleton_key="app_office")
            if getattr(win, "_initialized", False):
                return win
            win._initialized = True
            build_office_suite(
                win.content,
                root,
                self.config,
                palette=wm.palette,
                on_status=win.set_status,
                on_toast=push_toast,
                attach_clip_fn=attach_clipboard_menu,
            )
            return win

        # =====================================================================
        # APP 9: ONIX SANDBOX STORE & PERMISSOES TCC / FLATSEAL
        # =====================================================================
        def open_packages_tcc():
            win = wm.open_window("Onix Sandbox Store & Permissoes TCC", icon_tag="PKG", width=900, height=560, singleton_key="app_packages")
            if getattr(win, "_initialized", False):
                return win
            win._initialized = True
            p = wm.palette

            top = tk.Frame(win.content, bg=p["surface"])
            top.pack(fill=tk.X)
            hh, out_box = make_scrolled_text(win.content, font=("Consolas", 9), bg="#050912", readonly=True)
            hh.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)

            def run_pkg(ag, vb, args, title):
                win.set_status("Consultando %s..." % title)
                run_action_async(ag, vb, args, title, lambda o: (insert_colored(out_box, "=== %s ===\n%s\n" % (title, o), clear=True), win.set_status("Concluido: %s" % title)))

            def do_toggle_tcc():
                app_id = simpledialog.askstring("Permissao TCC (s/N)", "ID do App (ex.: org.mozilla.firefox, onix.office):", parent=root)
                if not app_id:
                    return
                cap = simpledialog.askstring("Permissao TCC (s/N)", "Permissao (camera, microphone, network, filesystem_rw, clipboard, usb):", parent=root)
                if not cap:
                    return
                allow = messagebox.askyesno("Permissao TCC", "PERMITIR '%s' para '%s'?\n(Nao = NEGAR)" % (cap.strip(), app_id.strip()), parent=root)
                run_pkg("packages", "tcc_set", {"app": app_id.strip(), "capability": cap.strip().lower(), "allowed": bool(allow)}, "TCC %s.%s" % (app_id.strip(), cap.strip()))

            for bl, bfn in (
                ("Catalogo Sandbox", lambda: run_pkg("packages", "store_catalog", {}, "Catalogo Onix Sandbox Store")),
                ("Permissoes TCC", lambda: run_pkg("packages", "tcc_status", {}, "Matriz TCC / Flatseal")),
                ("Alterar TCC (s/N)", do_toggle_tcc),
                ("Gerenciadores", lambda: run_pkg("packages", "backends", {}, "Gerenciadores de Pacotes")),
                ("Pacotes Instalados", lambda: run_pkg("packages", "list_installed", {"limit": 25}, "Pacotes Instalados")),
                ("Conteineres/MicroVMs", lambda: run_pkg("linux", "containers_audit", {}, "Conteineres & MicroVMs")),
            ):
                tk.Button(top, text=bl, command=bfn, bg=p["card"], fg=p["emerald"] if "TCC" in bl else p["text"], font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=10, pady=5, cursor="hand2").pack(side=tk.LEFT, padx=4, pady=5)

            run_pkg("packages", "tcc_status", {}, "Matriz TCC / Flatseal")
            return win

        # =====================================================================
        # APP 10: KALI SECOPS & DFIR LAB (COMPATIBILIDADE KALI LINUX ZERO-TRUST)
        # =====================================================================
        def open_kali_lab():
            from tkinter import filedialog

            win = wm.open_window("Kali SecOps & DFIR Lab (Zero-Trust)", icon_tag="KALI", width=940, height=580, singleton_key="app_kali")
            if getattr(win, "_initialized", False):
                return win
            win._initialized = True
            p = wm.palette

            top = tk.Frame(win.content, bg=p["surface"])
            top.pack(fill=tk.X)
            hh, out_box = make_scrolled_text(win.content, font=("Consolas", 9), bg="#050912", readonly=True)
            hh.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)

            def run_k(vb, args, title):
                win.set_status("Kali SecOps: %s..." % title)
                run_action_async("secops", vb, args, title, lambda o: (insert_colored(out_box, "=== %s ===\n%s\n" % (title, o), clear=True), win.set_status("Concluido: %s" % title)))

            def do_triage():
                fp = filedialog.askopenfilename(title="Triagem Forense DFIR (Onix / Kali)", parent=root)
                if fp:
                    run_k("file_triage", {"path": fp}, "Triagem DFIR")

            def do_hashid():
                s = simpledialog.askstring("Kali hashid", "Cole o hash ou token para identificacao:", parent=root)
                if s:
                    run_k("hash_id", {"sample": s}, "Identificador de Hash")

            def do_http():
                u = simpledialog.askstring("Auditoria HTTP", "URL para auditar cabecalhos de seguranca (ex.: http://127.0.0.1:8787):", parent=root)
                if u:
                    run_k("http_audit", {"url": u}, "Auditoria HTTP")

            def do_tls():
                h = simpledialog.askstring("Auditoria TLS/SSL", "Host para auditar certificado X.509 (ex.: example.com):", parent=root)
                if h:
                    run_k("tls_audit", {"host": h, "port": 443}, "Auditoria TLS/SSL")

            def do_undercover():
                nxt = "onix_dark" if wm.theme_name == "kali" else "kali"
                apply_desktop_theme(nxt)
                win.set_status("Modo %s ativado" % ("Onix Desktop Undercover" if nxt == "onix_dark" else "Kali Dragon Dark"))

            for bl, bfn, bfg in (
                ("Suite Kali", lambda: run_k("kali_status", {}, "Kali SecOps & Categorias"), p["cyan"]),
                ("Triagem DFIR...", do_triage, p["emerald"]),
                ("Hash ID...", do_hashid, p["text"]),
                ("Portas Loopback", lambda: run_k("local_ports", {"host": "127.0.0.1"}, "Portas Loopback"), p["amber"]),
                ("HTTP Audit...", do_http, p["text"]),
                ("TLS/SSL...", do_tls, p["text"]),
                ("Undercover (Onix/Kali)", do_undercover, p["violet"]),
            ):
                tk.Button(top, text=bl, command=bfn, bg=p["card"], fg=bfg, font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=9, pady=5, cursor="hand2").pack(side=tk.LEFT, padx=3, pady=5)

            run_k("kali_status", {}, "Kali SecOps & Categorias")
            return win

        # =====================================================================
        # APP 11: ONIX IA (16D / 512 CAMADAS + WATCHDOG + HUB)
        # =====================================================================
        def open_brain_studio():
            from tkinter import filedialog

            win = wm.open_window("Onix IA (16D / 512 Camadas)", icon_tag="BRAIN", width=940, height=580, singleton_key="app_brain")
            if getattr(win, "_initialized", False):
                return win
            win._initialized = True
            p = wm.palette

            top = tk.Frame(win.content, bg=p["surface"])
            top.pack(fill=tk.X)
            hh, out_box = make_scrolled_text(win.content, font=("Consolas", 9), bg="#050912", readonly=True)
            hh.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)

            ask_bar = tk.Frame(win.content, bg=p["surface"])
            ask_bar.pack(fill=tk.X, padx=6, pady=(0, 6))
            tk.Label(ask_bar, text="Pergunte a Onix IA:", bg=p["surface"], fg=p["violet"], font=("Segoe UI", 8, "bold")).pack(side=tk.LEFT, padx=(6, 4))
            q_var = tk.StringVar()
            q_ent = tk.Entry(ask_bar, textvariable=q_var, bg=p["card"], fg=p["text"], insertbackground=p["cyan"], font=("Consolas", 10), relief=tk.FLAT)
            q_ent.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=4, pady=5, ipady=3)
            attach_clipboard_menu(q_ent, readonly=False)

            def run_brain_cmd(cmd_str: str, title: str = ""):
                txt = str(cmd_str or "").strip()
                if not txt:
                    return
                win.set_status("Onix IA: %s..." % (title or txt[:36]))

                def _worker():
                    try:
                        intent = self.prompt_engine.interpret(self.core, txt)
                        if intent.actions:
                            res = self.router.execute(intent, confirm_fn=modal_confirm)
                            full_out = ((intent.reply + "\n") if intent.reply else "") + res
                        else:
                            full_out = intent.reply or "(sem resposta)"
                    except Exception as exc:
                        full_out = "[ERRO] %s: %s" % (type(exc).__name__, exc)
                    root.after(0, lambda: (
                        insert_colored(out_box, "\n>>> %s\n%s\n" % (txt, full_out), clear=False),
                        win.set_status("Concluido: %s" % (title or txt[:36])),
                    ))

                threading.Thread(target=_worker, daemon=True).start()

            def do_send(_e=None):
                q = q_var.get().strip()
                if not q:
                    return
                q_var.set("")
                run_brain_cmd(q, "Consulta 16D")

            def do_memorize():
                fact = simpledialog.askstring("Memorizar no Hipocampo D10", "Fato ou conhecimento para salvar na Memoria Semantica:", parent=root)
                if fact:
                    run_brain_cmd("memorizar " + fact.strip(), "Memorizar D10")

            def do_recall():
                q = simpledialog.askstring("Lembrar (Hipocampo D10)", "Termo de busca na Memoria Semantica:", parent=root)
                if q:
                    run_brain_cmd("lembrar " + q.strip(), "Lembrar D10")

            def do_export_html():
                fp = filedialog.asksaveasfilename(title="Exportar Relatorio Executivo HTML", defaultextension=".html", initialfile="onix_report.html", parent=root)
                if fp:
                    run_brain_cmd("relatorio html " + fp, "Relatorio HTML")

            q_ent.bind("<Return>", do_send)
            tk.Button(ask_bar, text="Enviar", command=do_send, bg=p["violet"], fg="#060A14", font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=12, pady=4, cursor="hand2").pack(side=tk.RIGHT, padx=6)

            for bl, bfn, bfg in (
                ("Status 16D", lambda: run_brain_cmd("cerebro", "Status 16D"), p["violet"]),
                ("Consolidar REM", lambda: run_brain_cmd("consolidar", "Consolidar REM"), p["emerald"]),
                ("Working Memory", lambda: run_brain_cmd("contexto", "Working Memory"), p["cyan"]),
                ("Watchdog", lambda: run_brain_cmd("watchdog", "SystemWatchdog"), p["amber"]),
                ("Compliance", lambda: run_brain_cmd("compliance", "Conformidade"), p["emerald"]),
                ("Timeline", lambda: run_brain_cmd("timeline", "Time-Travel"), p["emerald"]),
                ("MCP", lambda: run_brain_cmd("mcp", "MCP Server"), p["violet"]),
                ("Hub v5.2", lambda: run_brain_cmd("hub", "Hub Unificado"), p["cyan"]),
                ("Memorizar...", do_memorize, p["text"]),
                ("Lembrar...", do_recall, p["text"]),
                ("Relatorio HTML...", do_export_html, p["emerald"]),
            ):
                tk.Button(top, text=bl, command=bfn, bg=p["card"], fg=bfg, font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=8, pady=5, cursor="hand2").pack(side=tk.LEFT, padx=3, pady=5)

            run_brain_cmd("cerebro", "Status 16D")
            return win

        APP_LAUNCHERS = {
            "terminal": open_terminal,
            "office": open_office_suite,
            "files": open_file_explorer,
            "monitor": open_system_monitor,
            "security": open_security_center,
            "kali": open_kali_lab,
            "brain": open_brain_studio,
            "packages": open_packages_tcc,
            "editor": open_editor,
            "settings": open_settings,
            "help": open_help_window,
        }

        def launch_app(app_key: str):
            close_popups()
            fn = APP_LAUNCHERS.get(app_key)
            if fn:
                fn()

        for wl, wfn in (
            ("Office", lambda: launch_app("office")),
            ("Arquivos", lambda: launch_app("files")),
            ("Seguranca", lambda: launch_app("security")),
        ):
            tk.Button(dw_btn_row, text=wl, command=wfn, bg=PALETTE["card"], fg=PALETTE["cyan"], activebackground=PALETTE["cyan"], activeforeground="#060A14", font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=8, pady=4, cursor="hand2").pack(side=tk.LEFT, padx=3, expand=True, fill=tk.X)

        # === BUSCA SPOTLIGHT (Ctrl+Space) ===
        def toggle_spotlight():
            if popups["spotlight"] is not None:
                close_popups()
                return
            close_popups()
            p = wm.palette
            sp = tk.Frame(workspace, bg=p["surface"], highlightthickness=2, highlightbackground=p["cyan"])
            aw, ah = wm.workspace_size()
            sw, sh = 560, 360
            sp.place(x=max(16, (aw - sw) // 2), y=max(24, int(ah * 0.14)), width=sw, height=sh)
            sp.lift()
            popups["spotlight"] = sp

            tk.Label(sp, text="ONIX SPOTLIGHT - Busca de Aplicativos, Planos & Comandos", bg=p["title_active"], fg=p["cyan"], font=("Segoe UI", 9, "bold"), anchor="w", padx=12, pady=8).pack(fill=tk.X)

            q_var = tk.StringVar()
            q_entry = tk.Entry(sp, textvariable=q_var, bg=p["card"], fg=p["text"], insertbackground=p["cyan"], font=("Consolas", 11), relief=tk.FLAT, highlightthickness=1, highlightbackground=p["cyan"])
            q_entry.pack(fill=tk.X, padx=12, pady=10, ipady=6)
            attach_clipboard_menu(q_entry, readonly=False)

            lb = tk.Listbox(sp, bg="#050912", fg=p["text"], selectbackground=p["cyan"], selectforeground="#060A14", font=("Consolas", 9), relief=tk.FLAT, bd=0)
            lb.pack(fill=tk.BOTH, expand=True, padx=12, pady=(0, 12))

            catalog = [
                ("[APP] Terminal Onix (Zero-Trust)", lambda: launch_app("terminal")),
                ("[APP] Onix Office Suite (Writer DOCX / Calc XLSX / Slides)", lambda: launch_app("office")),
                ("[APP] Explorador de Arquivos (Copiar/Recortar/Colar)", lambda: launch_app("files")),
                ("[APP] Monitor do Sistema & Processos", lambda: launch_app("monitor")),
                ("[APP] Centro de Seguranca & Defesa", lambda: launch_app("security")),
                ("[APP] Kali SecOps & DFIR Lab (hashid / TLS / HTTP / Undercover)", lambda: launch_app("kali")),
                ("[APP] Onix IA (16D / 512L / REM / Watchdog)", lambda: launch_app("brain")),
                ("[APP] Onix Sandbox Store & Permissoes TCC", lambda: launch_app("packages")),
                ("[APP] Bloco de Notas Seguro", lambda: launch_app("editor")),
                ("[APP] Configuracoes & Temas", lambda: launch_app("settings")),
                ("[APP] Central de Ajuda & Guias", lambda: launch_app("help")),
                ("[WM]  Organizar Janelas em Cascata", lambda: (close_popups(), wm.arrange_cascade())),
                ("[WM]  Organizar Janelas Lado a Lado (Tile)", lambda: (close_popups(), wm.arrange_tile())),
                ("[DOCTOR] Executar System Doctor (10 Pilares)", lambda: (close_popups(), open_terminal("sistema doctor"))),
                ("[GEN]    Imutabilidade A/B & Geracoes NixOS", lambda: (close_popups(), open_terminal("imutabilidade"))),
                ("[PAM]    Auditoria de Identidade PAM & FIDO2", lambda: (close_popups(), open_terminal("identidade"))),
                ("[SOC]    Telemetria SOC/eBPF & Anomalias", lambda: (close_popups(), open_terminal("telemetria"))),
                ("[EBPF]   Runtime Watch (eBPF CO-RE + Canarios)", lambda: (close_popups(), open_terminal("watch"))),
                ("[FWL7]   Firewall Aplicacional L7 (Outbound)", lambda: (close_popups(), open_terminal("fwl7"))),
                ("[FLEET]  Conformidade Corporativa Frota (Ed25519)", lambda: (close_popups(), open_terminal("frota"))),
                ("[FIDO2]  Portao de Aprovacao FIDO2 / Hardware", lambda: (close_popups(), open_terminal("fido2-gate"))),
                ("[TCB]    Auditoria TCB Memory-Safe (Asterinas / Redox)", lambda: (close_popups(), open_terminal("tcb"))),
                ("[ATTEST] Atestacao Remota Ed25519 (GrapheneOS Auditor)", lambda: (close_popups(), open_terminal("atestar"))),
                ("[CAPS]   CapabilityBroker Delegavel/Revogavel (seL4)", lambda: (close_popups(), open_terminal("caps"))),
                ("[IGN]    Manifesto Declarativo Ignition (Flatcar)", lambda: (close_popups(), open_terminal("ignition"))),
                ("[BFS]    Busca por Metadados Haiku BFS (ext=py)", lambda: (close_popups(), open_terminal("buscar-meta ext=py"))),
                ("[PLEDGE] OpenBSD pledge(2) / unveil(2) & Capsicum", lambda: (close_popups(), open_terminal("pledge"))),
                ("[VERIEX] NetBSD Veriexec / Darwin SSV SHA-256", lambda: (close_popups(), open_terminal("veriexec"))),
                ("[SMF]    illumos SMF & MINIX 3 Reincarnation Server", lambda: (close_popups(), open_terminal("smf"))),
                ("[9P]     Plan 9 Virtual Namespace (/onix)", lambda: (close_popups(), open_terminal("9p /onix"))),
                ("[DTRACE] Sondas Dinamicas & quantize() DTrace", lambda: (close_popups(), open_terminal("dtrace"))),
                ("[UNIX]   Auditoria Compatibilidade Unix / BSD", lambda: (close_popups(), open_terminal("unix"))),
                ("[IA]     Onix IA (16D / 512 Camadas)", lambda: (close_popups(), open_terminal("cerebro"))),
                ("[HUB]    Hub Unificado v5.2 (10 Subsistemas)", lambda: (close_popups(), open_terminal("hub"))),
                ("[COMP]   Conformidade Internacional (NIST/OWASP/ISO/CIS)", lambda: (close_popups(), open_terminal("compliance"))),
                ("[EXEC]   Plano Executivo: @auditoria-executiva", lambda: (close_popups(), open_terminal("@auditoria-executiva"))),
                ("[TIME]   Time-Travel Timeline (Diff / Proof / Rollback)", lambda: (close_popups(), open_terminal("timeline"))),
                ("[MCP]    Servidor & Sandbox MCP Zero-Trust (17 Tools)", lambda: (close_popups(), open_terminal("mcp"))),
                ("[WATCH]  SystemWatchdog (Integridade & Auto-Cura SMF)", lambda: (close_popups(), open_terminal("watchdog"))),
                ("[REM]    Consolidar Sinapses REM (Onix IA)", lambda: (close_popups(), open_terminal("consolidar"))),
                ("[TOOLS]  Ecossistema 20 Ferramentas (NATIVE + STDLIB)", lambda: (close_popups(), open_terminal("ferramentas"))),
                ("[OS]     Portabilidade Universal Multi-SO", lambda: (close_popups(), open_terminal("plataforma"))),
                ("[TRIVY]  Auditoria Supply-Chain & IaC (Trivy)", lambda: (close_popups(), open_terminal("trivy"))),
                ("[NU]     Tabela Estruturada Nushell (nu tools)", lambda: (close_popups(), open_terminal("nu tools"))),
                ("[FULL]   Plano Total: @sistema-completo", lambda: (close_popups(), open_terminal("@sistema-completo"))),
                ("[IA]     Plano Completo Unix/BSD (@auditoria-unix)", lambda: (close_popups(), open_terminal("@auditoria-unix"))),
                ("[GPU]    Dominio Gaming / GPU (Vulkan & DX12)", lambda: (close_popups(), open_terminal("gaming"))),
                ("[TCC]    Matriz de Permissoes TCC / Flatseal", lambda: (close_popups(), open_terminal("pacotes tcc"))),
                ("[SBOM]   Gerar SBOM Criptografico SHA-256", lambda: (close_popups(), open_terminal("sbom"))),
                ("[KERNEL] Auditoria de Isolamento & Namespaces", lambda: (close_popups(), open_terminal("isolamento"))),
                ("[AUDIO]  Subsistemas de Audio & Bluetooth", lambda: (close_popups(), open_terminal("hardware audio"))),
                ("[VPN]    Subsistemas de VPN & Wi-Fi", lambda: (close_popups(), open_terminal("rede vpn"))),
                ("[SIEM]   Exportar Trilha Auditoria CEF", lambda: (close_popups(), open_terminal("auditoria siem 10"))),
                ("[COFRE]  Status do Cofre Criptografico", lambda: (close_popups(), open_terminal("cofre status"))),
            ]
            for tname, tmeta in sorted(PROMPT_TEMPLATES.items()):
                catalog.append(("[PLANO] @%s - %s" % (tname, tmeta["description"][:44]), lambda tn=tname: (close_popups(), open_terminal("@" + tn))))

            filtered = []

            def rebuild_list(*_args):
                q = q_var.get().strip().lower()
                lb.delete(0, tk.END)
                filtered.clear()
                for label, cb in catalog:
                    if not q or q in label.lower():
                        lb.insert(tk.END, label)
                        filtered.append(cb)
                if q:
                    lb.insert(tk.END, "[EXEC] Executar no Terminal: %s" % q_var.get().strip())
                    filtered.append(lambda cmd=q_var.get().strip(): (close_popups(), open_terminal(cmd)))
                if filtered:
                    lb.selection_set(0)

            def run_selected(_evt=None):
                sel = lb.curselection()
                idx = sel[0] if sel else 0
                if 0 <= idx < len(filtered):
                    filtered[idx]()

            q_var.trace_add("write", rebuild_list)
            q_entry.bind("<Return>", run_selected)
            lb.bind("<Double-Button-1>", run_selected)
            lb.bind("<Return>", run_selected)
            rebuild_list()
            q_entry.focus_set()

        search_btn.configure(command=toggle_spotlight)
        taskview_btn.configure(command=lambda: toggle_window_switcher())
        for _w_clk in (clock_box, clock_time_lbl, clock_date_lbl):
            _w_clk.bind("<Button-1>", lambda _e: toggle_notif_drawer())
        busy_badge.bind("<Button-1>", lambda _e: toggle_spotlight())
        sys_tray_lbl.bind("<Button-1>", lambda _e: launch_app("monitor"))

        # === ICONES VETORIAIS NA AREA DE TRABALHO (GRADE 2 COLUNAS ONIX OS) ===
        icon_col = tk.Frame(workspace, bg=PALETTE["desktop"])
        icon_col.place(x=14, y=14)

        for idx_ic, (tag, title, key) in enumerate(DESKTOP_ICONS):
            accent = wm.palette.get(APP_ACCENT_KEYS.get(tag, "cyan"), wm.palette["cyan"])
            card = tk.Frame(icon_col, bg=PALETTE["desktop"], width=86, height=82, highlightthickness=1, highlightbackground=PALETTE["desktop"], cursor="hand2")
            ic_r = idx_ic % 5
            ic_c = idx_ic // 5
            card.grid(row=ic_r, column=ic_c, padx=4, pady=3)
            card.grid_propagate(False)
            card.pack_propagate(False)

            ic_cv = tk.Canvas(card, width=44, height=44, bg=PALETTE["desktop"], highlightthickness=0, bd=0)
            ic_cv.pack(pady=(5, 2))
            _draw_vector_icon(ic_cv, tag, accent, PALETTE["card"], PALETTE["text"], size=44)

            lbl = tk.Label(card, text=title, bg=PALETTE["desktop"], fg=PALETTE["text"], font=("Segoe UI", 8), justify=tk.CENTER)
            lbl.pack()
            ui_state["icon_canvases"].append((ic_cv, tag, card, lbl))

            def _bind_icon(c=card, cv=ic_cv, l=lbl, k=key, tg=tag):
                def _enter(_e):
                    pc = wm.palette
                    acc = pc.get(APP_ACCENT_KEYS.get(tg, "cyan"), pc["cyan"])
                    c.configure(highlightbackground=acc, bg=pc["surface"])
                    cv.configure(bg=pc["surface"])
                    l.configure(bg=pc["surface"])

                def _leave(_e):
                    pc = wm.palette
                    c.configure(highlightbackground=pc["desktop"], bg=pc["desktop"])
                    cv.configure(bg=pc["desktop"])
                    l.configure(bg=pc["desktop"])

                for w in (c, cv, l):
                    w.bind("<Double-Button-1>", lambda _e, app=k: launch_app(app))
                    w.bind("<Enter>", _enter)
                    w.bind("<Leave>", _leave)

            _bind_icon()

        # === ICONES VETORIAIS NO DOCK FLUTUANTE CENTRALIZADO ===
        for tag, _title, key in DESKTOP_ICONS:
            accent = wm.palette.get(APP_ACCENT_KEYS.get(tag, "cyan"), wm.palette["cyan"])
            wrap = tk.Frame(dock_apps_frame, bg=PALETTE["taskbar"], padx=3, pady=2, cursor="hand2")
            wrap.pack(side=tk.LEFT)
            dcv = tk.Canvas(wrap, width=32, height=32, bg=PALETTE["taskbar"], highlightthickness=0, bd=0, cursor="hand2")
            dcv.pack()
            _draw_vector_icon(dcv, tag, accent, PALETTE["card"], PALETTE["text"], size=32)
            ui_state["dock_canvases"].append((dcv, tag, wrap))

            def _bind_dock(cv=dcv, wr=wrap, k=key, tg=tag):
                for w in (cv, wr):
                    w.bind("<Button-1>", lambda _e, app=k: launch_app(app))
                    w.bind("<Enter>", lambda _e, c=cv, t=tg: _draw_vector_icon(c, t, wm.palette.get(APP_ACCENT_KEYS.get(t, "cyan"), wm.palette["cyan"]), wm.palette["hover"], wm.palette["text"], size=32))
                    w.bind("<Leave>", lambda _e, c=cv, t=tg: _draw_vector_icon(c, t, wm.palette.get(APP_ACCENT_KEYS.get(t, "cyan"), wm.palette["cyan"]), wm.palette["card"], wm.palette["text"], size=32))

            _bind_dock()

        audit_badge.bind("<Button-1>", lambda _e: launch_app("security"))

        # === MENU INICIAR ONIX OS (ANCORADO NA BASE ESQUERDA, 2 COLUNAS + LIVE TILES) ===
        def toggle_start_menu(_evt=None):
            if popups["start"] is not None:
                close_popups()
                return
            close_popups()
            p = wm.palette
            aw, ah = wm.workspace_size()
            mw, mh = min(610, aw - 16), min(490, ah - 12)
            menu = tk.Frame(workspace, bg=p["surface"], width=mw, height=mh, highlightthickness=1, highlightbackground=p["border_active"])
            menu.place(x=0, y=max(0, ah - mh), width=mw, height=mh)
            menu.lift()
            popups["start"] = menu

            # Coluna 0: Rail fino de sistema (Usuario, Arquivos, Configuracoes, Energia)
            rail = tk.Frame(menu, bg=p["taskbar"], width=44)
            rail.pack(side=tk.LEFT, fill=tk.Y)
            rail.pack_propagate(False)
            tk.Label(rail, text="=", bg=p["taskbar"], fg=p["text"], font=("Consolas", 11, "bold"), pady=10).pack(fill=tk.X)
            tk.Button(rail, text="X", command=root.destroy, bg=p["taskbar"], fg=p["crimson"], activebackground="#E81123", activeforeground="#FFFFFF", font=("Consolas", 9, "bold"), relief=tk.FLAT, pady=10, cursor="hand2").pack(side=tk.BOTTOM, fill=tk.X)
            tk.Button(rail, text="CFG", command=lambda: launch_app("settings"), bg=p["taskbar"], fg=p["text"], activebackground=p["hover"], font=("Consolas", 7, "bold"), relief=tk.FLAT, pady=9, cursor="hand2").pack(side=tk.BOTTOM, fill=tk.X)
            tk.Button(rail, text="ARQ", command=lambda: launch_app("files"), bg=p["taskbar"], fg=p["amber"], activebackground=p["hover"], font=("Consolas", 7, "bold"), relief=tk.FLAT, pady=9, cursor="hand2").pack(side=tk.BOTTOM, fill=tk.X)

            # Coluna 1: Lista alfabetica de aplicativos Onix OS
            app_col = tk.Frame(menu, bg=p["surface"], width=220)
            app_col.pack(side=tk.LEFT, fill=tk.Y, padx=(6, 4), pady=8)
            app_col.pack_propagate(False)
            tk.Label(app_col, text="Todos os aplicativos", bg=p["surface"], fg=p["muted"], font=("Segoe UI", 8, "bold"), anchor="w", padx=6, pady=4).pack(fill=tk.X)

            for label, akey in (
                ("Bloco de Notas Seguro", "editor"),
                ("Central de Ajuda", "help"),
                ("Centro de Seguranca", "security"),
                ("Configuracoes", "settings"),
                ("Explorador de Arquivos", "files"),
                ("Kali SecOps & DFIR Lab", "kali"),
                ("Monitor do Sistema", "monitor"),
                ("Onix IA", "brain"),
                ("Onix Office Pro", "office"),
                ("Onix Sandbox Store (TCC)", "packages"),
                ("Terminal Onix (Zero-Trust)", "terminal"),
            ):
                tk.Button(
                    app_col,
                    text=label,
                    command=lambda k=akey: launch_app(k),
                    bg=p["surface"],
                    fg=p["text"],
                    activebackground=p["hover"],
                    activeforeground=p["cyan"],
                    font=("Segoe UI", 8),
                    anchor="w",
                    relief=tk.FLAT,
                    padx=8,
                    pady=6,
                    cursor="hand2",
                ).pack(fill=tk.X, pady=1)

            # Coluna 2: Live Tiles Onix OS
            tile_col = tk.Frame(menu, bg=p["surface"])
            tile_col.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(4, 10), pady=8)
            tk.Label(tile_col, text="Produtividade & Office", bg=p["surface"], fg=p["muted"], font=("Segoe UI", 8, "bold"), anchor="w", pady=4).pack(fill=tk.X)

            g1 = tk.Frame(tile_col, bg=p["surface"])
            g1.pack(fill=tk.X)
            for idx_g, (tl, sub, bg_t, cb_t) in enumerate((
                ("Onix Office Pro", "Writer / Calc / Slides", "#0078D7", lambda: launch_app("office")),
                ("Terminal Onix", "Zero-Trust CLI", "#1B3A5C", lambda: launch_app("terminal")),
                ("Arquivos", "Copiar / Colar", "#9A5B13", lambda: launch_app("files")),
                ("Monitor RAM", "Sparkline & eBPF", "#0F6E56", lambda: launch_app("monitor")),
            )):
                tr_i, tc_i = divmod(idx_g, 2)
                b = tk.Button(
                    g1,
                    text="%s\n%s" % (tl, sub),
                    command=cb_t,
                    bg=bg_t,
                    fg="#FFFFFF",
                    activebackground=p["hover"],
                    activeforeground="#FFFFFF",
                    font=("Segoe UI", 8, "bold"),
                    anchor="sw",
                    justify=tk.LEFT,
                    relief=tk.FLAT,
                    padx=10,
                    pady=10,
                    cursor="hand2",
                )
                b.grid(row=tr_i, column=tc_i, sticky="nsew", padx=3, pady=3)
                g1.columnconfigure(tc_i, weight=1)

            tk.Label(tile_col, text="Zero-Trust & Sistema (%s)" % active_dom_box["dom"].upper(), bg=p["surface"], fg=p["muted"], font=("Segoe UI", 8, "bold"), anchor="w", pady=(10, 4)).pack(fill=tk.X)
            g2 = tk.Frame(tile_col, bg=p["surface"])
            g2.pack(fill=tk.X)
            for idx_g, (tl, sub, bg_t, cb_t) in enumerate((
                ("Centro Seguranca", "13 Agentes | SHA-256", "#4C1D95", lambda: launch_app("security")),
                ("Kali SecOps Lab", "DFIR / hashid / TLS", "#1B3B82", lambda: launch_app("kali")),
                ("Pacotes & TCC", "Sandbox Store", "#1E40AF", lambda: launch_app("packages")),
                ("Kali Undercover", "Alternar Onix / Kali", "#0E7490", lambda: (apply_desktop_theme("onix_dark" if wm.theme_name == "kali" else "kali"), close_popups())),
            )):
                tr_i, tc_i = divmod(idx_g, 2)
                b = tk.Button(
                    g2,
                    text="%s\n%s" % (tl, sub),
                    command=cb_t,
                    bg=bg_t,
                    fg="#FFFFFF",
                    activebackground=p["hover"],
                    activeforeground="#FFFFFF",
                    font=("Segoe UI", 8, "bold"),
                    anchor="sw",
                    justify=tk.LEFT,
                    relief=tk.FLAT,
                    padx=10,
                    pady=10,
                    cursor="hand2",
                )
                b.grid(row=tr_i, column=tc_i, sticky="nsew", padx=3, pady=3)
                g2.columnconfigure(tc_i, weight=1)

        for _w_st in (start_btn, start_cv):
            _w_st.bind("<Button-1>", toggle_start_menu)
            _w_st.bind("<Enter>", lambda _e: draw_onix_start_logo("#FFFFFF", wm.palette["border_active"]))
            _w_st.bind("<Leave>", lambda _e: draw_onix_start_logo(wm.palette["cyan"], wm.palette["taskbar"]))
        wallpaper.bind("<Button-1>", lambda _e: close_popups())

        # === MENU DE CONTEXTO DA AREA DE TRABALHO ===
        ctx_menu = tk.Menu(root, tearoff=0, bg=PALETTE["surface"], fg=PALETTE["text"], activebackground=PALETTE["cyan"], activeforeground="#060A14")
        ctx_menu.add_command(label="Busca Rapida (Ctrl+Space)", command=toggle_spotlight)
        ctx_menu.add_separator()
        ctx_menu.add_command(label="Abrir Terminal Onix", command=lambda: launch_app("terminal"))
        ctx_menu.add_command(label="Abrir Onix Office Suite", command=lambda: launch_app("office"))
        ctx_menu.add_command(label="Abrir Explorador de Arquivos", command=lambda: launch_app("files"))
        ctx_menu.add_command(label="Abrir Monitor do Sistema", command=lambda: launch_app("monitor"))
        ctx_menu.add_command(label="Abrir Centro de Seguranca", command=lambda: launch_app("security"))
        ctx_menu.add_command(label="Abrir Bloco de Notas Seguro", command=lambda: launch_app("editor"))
        ctx_menu.add_command(label="Abrir Configuracoes & Temas", command=lambda: launch_app("settings"))
        ctx_menu.add_separator()
        ctx_menu.add_command(label="Organizar em Cascata", command=wm.arrange_cascade)
        ctx_menu.add_command(label="Organizar Lado a Lado (Tile)", command=wm.arrange_tile)
        ctx_menu.add_command(label="Minimizar Todas as Janelas", command=wm.minimize_all)

        def show_ctx_menu(event):
            close_popups()
            try:
                ctx_menu.tk_popup(event.x_root, event.y_root)
            finally:
                ctx_menu.grab_release()

        wallpaper.bind("<Button-3>", show_ctx_menu)

        # === ATALHOS DE TECLADO ===
        def snap_active(direction: str):
            w = wm.focused_window()
            if w is None:
                return
            if direction == "left":
                w.snap_left()
            elif direction == "right":
                w.snap_right()
            elif direction == "up":
                w.maximize()
            elif direction == "down":
                if w.maximized or w.snapped:
                    w.restore_normal()
                else:
                    w.minimize()

        # === ALTERNADOR VISUAL DE JANELAS (Alt+Tab) ===
        def toggle_window_switcher():
            if popups.get("switcher") is not None:
                try:
                    popups["switcher"].destroy()
                except Exception:
                    pass
                popups["switcher"] = None
                return
            close_popups()
            wins = [w for w in wm.windows.values() if not w._closed and w.workspace_idx == wm.current_workspace]
            if not wins:
                push_toast("Janelas", "Nenhuma janela aberta nesta Area de Trabalho.", "info")
                return
            p = wm.palette
            sw_box = tk.Frame(workspace, bg=p["surface"], highlightthickness=2, highlightbackground=p["cyan"])
            aw, ah = wm.workspace_size()
            bw = min(560, max(340, len(wins) * 140))
            sw_box.place(x=max(16, (aw - bw) // 2), y=max(40, (ah - 140) // 2), width=bw)
            sw_box.lift()
            popups["switcher"] = sw_box
            tk.Label(sw_box, text="ALTERNAR JANELAS (Area %d/4 | Dom: %s)" % (wm.current_workspace, active_dom_box["dom"].upper()), bg=p["title_active"], fg=p["cyan"], font=("Segoe UI", 8, "bold"), anchor="w", padx=10, pady=6).pack(fill=tk.X)
            row = tk.Frame(sw_box, bg=p["surface"], padx=8, pady=10)
            row.pack(fill=tk.X)
            for w_obj in wins[:6]:
                is_f = (w_obj.win_id == wm.focused_id)
                tk.Button(
                    row,
                    text="[%s]\n%s" % (w_obj.icon_tag, w_obj.title[:16]),
                    command=lambda tgt=w_obj: (sw_box.destroy(), popups.__setitem__("switcher", None), tgt.restore_normal() if tgt.minimized else None, tgt.focus()),
                    bg=p["card"],
                    fg=p["cyan"] if is_f else p["text"],
                    font=("Segoe UI", 8, "bold"),
                    relief=tk.FLAT,
                    highlightthickness=2 if is_f else 1,
                    highlightbackground=p["cyan"] if is_f else p["border_inactive"],
                    padx=10,
                    pady=8,
                    cursor="hand2",
                ).pack(side=tk.LEFT, padx=4, expand=True, fill=tk.X)

        root.bind("<Escape>", lambda _e: close_popups())
        root.bind("<Alt-Tab>", lambda _e: (toggle_window_switcher(), "break")[1])
        root.bind("<Control-Shift-Tab>", lambda _e: (toggle_window_switcher(), "break")[1])
        root.bind("<Control-space>", lambda _e: (toggle_spotlight(), "break")[1])
        root.bind("<Control-k>", lambda _e: (toggle_spotlight(), "break")[1])
        root.bind("<Control-Tab>", lambda _e: (wm.cycle_focus(), "break")[1])
        root.bind("<Control-w>", lambda _e: (wm.close_focused(), "break")[1])
        root.bind("<Control-Shift-T>", lambda _e: launch_app("terminal"))
        root.bind("<Control-Shift-D>", lambda _e: open_terminal("sistema doctor"))
        root.bind("<Alt-Left>", lambda _e: (snap_active("left"), "break")[1])
        root.bind("<Alt-Right>", lambda _e: (snap_active("right"), "break")[1])
        root.bind("<Alt-Up>", lambda _e: (snap_active("up"), "break")[1])
        root.bind("<Alt-Down>", lambda _e: (snap_active("down"), "break")[1])
        for n in range(1, 5):
            root.bind("<Control-Key-%d>" % n, lambda _e, idx=n: (wm.switch_workspace(idx), push_toast("Area de Trabalho", "Alternado para Area %d de 4" % idx, "info"), "break")[2])

        def tick_clock():
            try:
                if not root.winfo_exists():
                    return
                clock_time_lbl.configure(text=time.strftime("%H:%M"))
                clock_date_lbl.configure(text=time.strftime("%d/%m/%Y"))
                dw_time_lbl.configure(text=time.strftime("%H:%M"))
                dw_date_lbl.configure(text="%s  |  Area %d/4" % (time.strftime("%d/%m/%Y"), wm.current_workspace))
                root.after(1000, tick_clock)
            except tk.TclError:
                pass

        def tick_widget_telemetry():
            try:
                if not root.winfo_exists():
                    return
                refresh_desktop_widget()
                root.after(10000, tick_widget_telemetry)
            except tk.TclError:
                pass

        refresh_tray()
        tick_clock()
        root.after(80, draw_wallpaper)
        root.after(120, open_terminal)
        root.after(200, tick_widget_telemetry)
        root.after(350, lambda: push_toast("Onix OS Desktop", "Layout moderno pronto. Copiar/Recortar/Colar ativos.", "ok"))

        try:
            root.mainloop()
        finally:
            try:
                self.core.shutdown()
            except Exception:
                pass
        return 0
