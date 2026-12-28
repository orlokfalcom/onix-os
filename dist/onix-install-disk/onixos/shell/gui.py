"""OnixDesktop - ambiente visual moderno (HUD dark) em Python stdlib (tkinter).

Mantem 100% da arquitetura do Onix OS:
    Entrada -> PromptEngine -> AICore -> Router -> PermissionPolicy + Supervisor -> Agentes
Toda acao sensivel exibe confirmacao humana em dialogo modal antes de executar.
"""

import threading
import time

from onixos.core.help_system import HelpSystem
from onixos.core.prompt_engine import PROMPT_MODES, PromptEngine, is_sensitive_command

PALETTE = {
    "bg": "#090D16",
    "surface": "#111827",
    "card": "#182235",
    "border": "#1F2937",
    "cyan": "#22D3EE",
    "violet": "#A78BFA",
    "emerald": "#34D399",
    "amber": "#FBBF24",
    "crimson": "#F87171",
    "text": "#F3F4F6",
    "muted": "#9CA3AF",
}

DOCK_ACTIONS = [
    ("Relatorio Executivo", "relatorio"),
    ("Motores Poliglotas", "nativos"),
    ("Telemetria Sistema", "sistema"),
    ("Postura Hardening", "hardening"),
    ("Auditoria SHA-256", "auditoria"),
    ("Escudo: Matriz", "escudo matriz"),
    ("Escudo: Persistencia", "escudo persistencia"),
    ("Escudo: Exfiltracao", "escudo exfiltracao"),
    ("Linux: Kernel", "linux kernel"),
    ("Linux: Servicos TCP", "linux servicos"),
    ("Processos & Portas", "processos"),
    ("Hardware & Discos", "hardware inventario"),
    ("Rede & Firewall", "rede firewall"),
    ("Plano: Auditoria SO", "@auditoria-so"),
    ("Plano: Auditoria Total", "@auditoria-completa"),
    ("Plano: Contra-Espionagem", "@contra-espionagem"),
    ("Tour & Ajuda", "/tour"),
]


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
        import tkinter as tk
        from tkinter import messagebox, ttk

        root = tk.Tk()
        root.title("%s v%s - Desktop HUD" % (self.config.system_name, self.config.version))
        root.geometry("1180x720")
        root.minsize(920, 580)
        root.configure(bg=PALETTE["bg"])

        style = ttk.Style()
        try:
            style.theme_use("clam")
        except Exception:
            pass
        style.configure("Dark.TFrame", background=PALETTE["bg"])
        style.configure("Surface.TFrame", background=PALETTE["surface"])
        style.configure("Card.TFrame", background=PALETTE["card"])
        style.configure("TCombobox", fieldbackground=PALETTE["card"], background=PALETTE["card"], foreground=PALETTE["text"])

        # === TOP HUD BAR ===
        topbar = tk.Frame(root, bg=PALETTE["surface"], height=54, highlightthickness=1, highlightbackground=PALETTE["border"])
        topbar.pack(fill=tk.X, side=tk.TOP)
        topbar.pack_propagate(False)

        tk.Label(
            topbar,
            text="ONIX OS",
            bg=PALETTE["surface"],
            fg=PALETTE["cyan"],
            font=("Segoe UI", 15, "bold"),
        ).pack(side=tk.LEFT, padx=(16, 8))

        tk.Label(
            topbar,
            text="v%s  |  NUCLEO: %s (%s)" % (self.config.version, self.core.name.upper(), self.origin),
            bg=PALETTE["card"],
            fg=PALETTE["violet"],
            font=("Consolas", 9, "bold"),
            padx=10,
            pady=4,
        ).pack(side=tk.LEFT, padx=6)

        audit_badge = tk.Label(
            topbar,
            text="SHA-256: VERIFICANDO",
            bg=PALETTE["card"],
            fg=PALETTE["emerald"],
            font=("Consolas", 9, "bold"),
            padx=10,
            pady=4,
        )
        audit_badge.pack(side=tk.LEFT, padx=6)

        status_badge = tk.Label(
            topbar,
            text="PRONTO",
            bg=PALETTE["card"],
            fg=PALETTE["cyan"],
            font=("Consolas", 9, "bold"),
            padx=10,
            pady=4,
        )
        status_badge.pack(side=tk.LEFT, padx=6)

        clock_lbl = tk.Label(
            topbar,
            text="",
            bg=PALETTE["surface"],
            fg=PALETTE["muted"],
            font=("Consolas", 10, "bold"),
        )
        clock_lbl.pack(side=tk.RIGHT, padx=16)

        mode_var = tk.StringVar(value=self.prompt_engine.mode)
        mode_box = ttk.Combobox(topbar, textvariable=mode_var, values=sorted(PROMPT_MODES), state="readonly", width=10)
        mode_box.pack(side=tk.RIGHT, padx=8)
        tk.Label(topbar, text="MODO:", bg=PALETTE["surface"], fg=PALETTE["muted"], font=("Segoe UI", 9, "bold")).pack(side=tk.RIGHT)

        def on_mode_change(_evt=None):
            msg = self.prompt_engine.set_mode(mode_var.get())
            append_console(msg + "\n", "cyan")

        mode_box.bind("<<ComboboxSelected>>", on_mode_change)

        # === MAIN 3-COLUMN WORKSPACE ===
        body = tk.Frame(root, bg=PALETTE["bg"])
        body.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        # Left Dock
        dock = tk.Frame(body, bg=PALETTE["surface"], width=215, highlightthickness=1, highlightbackground=PALETTE["border"])
        dock.pack(side=tk.LEFT, fill=tk.Y, padx=(0, 10))
        dock.pack_propagate(False)

        tk.Label(
            dock,
            text="ACOES RAPIDAS",
            bg=PALETTE["surface"],
            fg=PALETTE["cyan"],
            font=("Segoe UI", 9, "bold"),
            anchor="w",
        ).pack(fill=tk.X, padx=12, pady=(12, 8))

        # Center Console Panel
        center = tk.Frame(body, bg=PALETTE["surface"], highlightthickness=1, highlightbackground=PALETTE["border"])
        center.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 10))

        tk.Label(
            center,
            text="CONSOLE INTERATIVO ONIX OS",
            bg=PALETTE["surface"],
            fg=PALETTE["muted"],
            font=("Segoe UI", 9, "bold"),
            anchor="w",
        ).pack(fill=tk.X, padx=12, pady=(10, 4))

        console_txt = tk.Text(
            center,
            bg="#060A12",
            fg=PALETTE["text"],
            insertbackground=PALETTE["cyan"],
            font=("Consolas", 10),
            wrap=tk.WORD,
            relief=tk.FLAT,
            padx=12,
            pady=10,
        )
        console_txt.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 8))
        console_txt.tag_configure("cyan", foreground=PALETTE["cyan"])
        console_txt.tag_configure("violet", foreground=PALETTE["violet"])
        console_txt.tag_configure("emerald", foreground=PALETTE["emerald"])
        console_txt.tag_configure("amber", foreground=PALETTE["amber"])
        console_txt.tag_configure("crimson", foreground=PALETTE["crimson"])
        console_txt.tag_configure("muted", foreground=PALETTE["muted"])
        console_txt.configure(state=tk.DISABLED)

        # Command Input Bar
        input_bar = tk.Frame(center, bg=PALETTE["surface"])
        input_bar.pack(fill=tk.X, padx=10, pady=(0, 10))

        tk.Label(
            input_bar,
            text="onix>",
            bg=PALETTE["surface"],
            fg=PALETTE["cyan"],
            font=("Consolas", 11, "bold"),
        ).pack(side=tk.LEFT, padx=(2, 8))

        cmd_var = tk.StringVar()
        cmd_entry = tk.Entry(
            input_bar,
            textvariable=cmd_var,
            bg=PALETTE["card"],
            fg=PALETTE["text"],
            insertbackground=PALETTE["cyan"],
            font=("Consolas", 10),
            relief=tk.FLAT,
            highlightthickness=1,
            highlightbackground=PALETTE["cyan"],
        )
        cmd_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, ipady=6)

        # Right Telemetry HUD
        right = tk.Frame(body, bg=PALETTE["surface"], width=270, highlightthickness=1, highlightbackground=PALETTE["border"])
        right.pack(side=tk.RIGHT, fill=tk.Y)
        right.pack_propagate(False)

        tk.Label(
            right,
            text="SUPERVISOR & TELEMETRIA",
            bg=PALETTE["surface"],
            fg=PALETTE["violet"],
            font=("Segoe UI", 9, "bold"),
            anchor="w",
        ).pack(fill=tk.X, padx=12, pady=(12, 6))

        health_box = tk.Text(
            right,
            height=11,
            bg=PALETTE["card"],
            fg=PALETTE["emerald"],
            font=("Consolas", 9),
            relief=tk.FLAT,
            padx=8,
            pady=8,
        )
        health_box.pack(fill=tk.X, padx=10, pady=(0, 10))
        health_box.configure(state=tk.DISABLED)

        tk.Label(
            right,
            text="EVENTBUS (TEMPO REAL)",
            bg=PALETTE["surface"],
            fg=PALETTE["cyan"],
            font=("Segoe UI", 9, "bold"),
            anchor="w",
        ).pack(fill=tk.X, padx=12, pady=(4, 6))

        events_box = tk.Text(
            right,
            bg=PALETTE["card"],
            fg=PALETTE["muted"],
            font=("Consolas", 8),
            relief=tk.FLAT,
            padx=8,
            pady=8,
        )
        events_box.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 10))
        events_box.configure(state=tk.DISABLED)

        def append_console(text: str, default_tag: str = "") -> None:
            console_txt.configure(state=tk.NORMAL)
            for line in text.splitlines(True):
                up = line.upper()
                tag = default_tag
                if any(t in up for t in ("[ERRO]", "[NEGADO]", "[INTRUSAO]", "[ALERTA", "[RISCO]", "CRITICO", "[ISOLADO]")):
                    tag = "crimson"
                elif any(t in up for t in ("[OK]", "HEALTHY", "MUITO FORTE", "FORTE")):
                    tag = "emerald"
                elif any(t in up for t in ("[AVISO]", "[DRY-RUN]", "[CANCELADO]", "[SIMULACAO]")):
                    tag = "amber"
                elif line.startswith(("[ONIX", "[TEMPLATE", "===", "onix>")):
                    tag = "cyan"
                if tag:
                    console_txt.insert(tk.END, line, tag)
                else:
                    console_txt.insert(tk.END, line)
            console_txt.see(tk.END)
            console_txt.configure(state=tk.DISABLED)

        def refresh_hud() -> None:
            # Atualiza badge de auditoria
            audit = self.router.audit_log
            if audit is not None:
                ok, total, _ = audit.verify_chain()
                audit_badge.configure(
                    text="SHA-256: %s (%d)" % ("OK" if ok else "ALERTA", total),
                    fg=PALETTE["emerald"] if ok else PALETTE["crimson"],
                )
            # Atualiza painel Supervisor
            health_box.configure(state=tk.NORMAL)
            health_box.delete("1.0", tk.END)
            health_box.insert(tk.END, self.router.supervisor.report(self.router.agents.keys()))
            health_box.configure(state=tk.DISABLED)
            # Atualiza painel EventBus
            events_box.configure(state=tk.NORMAL)
            events_box.delete("1.0", tk.END)
            for ev in self.router.event_bus.recent(10):
                events_box.insert(tk.END, "[%s]\n %s\n" % (ev["topic"], ev["payload"]))
            events_box.configure(state=tk.DISABLED)

        def modal_confirm(action) -> bool:
            desc = action.description or "%s.%s" % (action.agent, action.verb)
            done = threading.Event()
            holder = [False]

            def _ask():
                holder[0] = bool(
                    messagebox.askyesno(
                        "Confirmacao Humana - Onix OS",
                        "Confirmar acao:\n\n%s?" % desc,
                    )
                )
                done.set()

            root.after(0, _ask)
            done.wait()
            return holder[0]

        def set_busy(busy: bool) -> None:
            status_badge.configure(
                text="EXECUTANDO..." if busy else "PRONTO",
                fg=PALETTE["amber"] if busy else PALETTE["cyan"],
            )

        def run_command_line(raw: str) -> None:
            line = (raw or "").strip()
            if not line:
                return
            display_line = "%s [REDIGIDO]" % line.split()[0] if is_sensitive_command(line) else line
            self._cmd_history.append(display_line)
            self._hist_idx = len(self._cmd_history)
            append_console("\nonix> %s\n" % display_line, "cyan")

            if line.startswith("/"):
                parts = line.split(None, 2)
                c = parts[0].lower()
                arg = line[len(c):].strip()
                if c in ("/exit", "/sair", "/quit"):
                    root.destroy()
                    return
                if c == "/help":
                    append_console(self.help_system.search(arg, active_mode=self.prompt_engine.mode) + "\n")
                elif c in ("/guide", "/guia"):
                    append_console(self.help_system.guide(arg) + "\n")
                elif c == "/tour":
                    append_console(self.help_system.tour() + "\n")
                elif c == "/status":
                    append_console(
                        "nucleo  : %s (%s)\nagentes : %d\nmodo    : %s\ndry-run : %s\n"
                        % (
                            self.core.name,
                            self.origin,
                            len(self.router.agents),
                            self.prompt_engine.mode,
                            "sim" if self.router.dry_run else "nao",
                        )
                    )
                elif c == "/agents":
                    for name, agent in sorted(self.router.agents.items()):
                        append_console("  %-8s %s\n" % (name, ", ".join(sorted(agent.capabilities))))
                elif c == "/core":
                    append_console("nucleo ativo: %s (%s)\n" % (self.core.name, self.origin))
                elif c == "/health":
                    append_console(self.router.supervisor.report(self.router.agents.keys()) + "\n")
                elif c == "/events":
                    limit = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 10
                    events = self.router.event_bus.recent(limit)
                    if not events:
                        append_console("Nenhum evento no EventBus.\n")
                    else:
                        for ev in events:
                            append_console("  %s [%-16s] %s\n" % (ev["ts"], ev["topic"], ev["payload"]))
                elif c == "/mode":
                    if not arg:
                        append_console("Modo atual: %s\n" % self.prompt_engine.mode)
                    else:
                        msg = self.prompt_engine.set_mode(arg)
                        mode_var.set(self.prompt_engine.mode)
                        append_console(msg + "\n", "cyan")
                elif c == "/templates":
                    append_console(self.prompt_engine.list_templates() + "\n")
                elif c == "/run" and len(parts) >= 2:
                    tpl_arg = parts[2] if len(parts) > 2 else ""
                    run_command_line("@%s %s" % (parts[1], tpl_arg))
                    return
                elif c == "/history":
                    hist = self.prompt_engine.history
                    if not hist:
                        append_console("Historico vazio.\n")
                    else:
                        for idx, h in enumerate(hist[-15:], max(1, len(hist) - 14)):
                            append_console("  %3d  %s\n" % (idx, h))
                elif c == "/audit" and self.router.audit_log:
                    ok, _, msg = self.router.audit_log.verify_chain()
                    append_console("[%s] %s\n" % ("OK" if ok else "ALERTA", msg))
                elif c == "/reset":
                    append_console(self.router.supervisor.reset(arg) + "\n")
                else:
                    append_console("Comando interno desconhecido: %s (use /help)\n" % c, "amber")
                refresh_hud()
                return

            set_busy(True)

            def _worker():
                try:
                    resolved = self.prompt_engine.resolve_history(line)
                    self.prompt_engine.record(resolved)
                    intent = self.prompt_engine.interpret(self.core, resolved)
                    if intent.reply and intent.actions:
                        root.after(0, lambda r=intent.reply: append_console(r + "\n", "cyan"))
                    result = self.router.execute(intent, confirm_fn=modal_confirm)
                    if result:
                        root.after(0, lambda res=result: append_console(res + "\n"))
                except Exception as exc:
                    err = "[ERRO] %s: %s\n" % (type(exc).__name__, exc)
                    root.after(0, lambda e=err: append_console(e, "crimson"))
                finally:
                    root.after(0, lambda: (set_busy(False), refresh_hud()))

            threading.Thread(target=_worker, daemon=True).start()

        def on_submit(_evt=None):
            text = cmd_var.get()
            cmd_var.set("")
            run_command_line(text)

        def on_hist_up(_evt):
            if self._cmd_history and self._hist_idx > 0:
                self._hist_idx -= 1
                cmd_var.set(self._cmd_history[self._hist_idx])
                cmd_entry.icursor(tk.END)
            return "break"

        def on_hist_down(_evt):
            if self._cmd_history and self._hist_idx < len(self._cmd_history) - 1:
                self._hist_idx += 1
                cmd_var.set(self._cmd_history[self._hist_idx])
                cmd_entry.icursor(tk.END)
            else:
                self._hist_idx = len(self._cmd_history)
                cmd_var.set("")
            return "break"

        cmd_entry.bind("<Return>", on_submit)
        cmd_entry.bind("<Up>", on_hist_up)
        cmd_entry.bind("<Down>", on_hist_down)

        tk.Button(
            input_bar,
            text="Executar",
            command=on_submit,
            bg=PALETTE["cyan"],
            fg="#090D16",
            font=("Segoe UI", 9, "bold"),
            relief=tk.FLAT,
            padx=14,
            pady=5,
            cursor="hand2",
        ).pack(side=tk.LEFT, padx=(8, 4))

        def clear_console():
            console_txt.configure(state=tk.NORMAL)
            console_txt.delete("1.0", tk.END)
            console_txt.configure(state=tk.DISABLED)

        tk.Button(
            input_bar,
            text="Limpar",
            command=clear_console,
            bg=PALETTE["card"],
            fg=PALETTE["muted"],
            font=("Segoe UI", 9),
            relief=tk.FLAT,
            padx=10,
            pady=5,
            cursor="hand2",
        ).pack(side=tk.LEFT)

        # Populate Left Dock Buttons
        for label, action_cmd in DOCK_ACTIONS:
            tk.Button(
                dock,
                text=label,
                command=lambda c=action_cmd: run_command_line(c),
                bg=PALETTE["card"],
                fg=PALETTE["text"],
                activebackground=PALETTE["cyan"],
                activeforeground="#090D16",
                font=("Segoe UI", 9),
                anchor="w",
                relief=tk.FLAT,
                padx=12,
                pady=6,
                cursor="hand2",
            ).pack(fill=tk.X, padx=10, pady=3)

        def tick_clock():
            clock_lbl.configure(text=time.strftime("%H:%M:%S"))
            root.after(1000, tick_clock)

        # Banner inicial no console visual
        append_console(
            "============================================================\n"
            "  ONIX OS v%s - Desktop HUD Moderno\n"
            "  Nucleo: %s (%s) | Agentes: %d | Seguranca: Zero-Trust\n"
            "  Use os botoes a esquerda ou digite comandos abaixo.\n"
            "============================================================\n"
            % (self.config.version, self.core.name, self.origin, len(self.router.agents)),
            "cyan",
        )
        refresh_hud()
        tick_clock()
        cmd_entry.focus_set()

        try:
            root.mainloop()
        finally:
            try:
                self.core.shutdown()
            except Exception:
                pass
        return 0
