"""Onix Office GUI - Suite completa Writer + Calc + Slides em tkinter stdlib.

Integra-se como janela nativa no OnixDesktop ou em modo standalone (`python main.py --office`).
"""

import os

from onixos.office.engine import (
    DECK_TEMPLATES,
    DECK_THEMES,
    DOC_TEMPLATES,
    SHEET_TEMPLATES,
    OnixCalcSheet,
    OnixSlidesDeck,
    OnixWriterDoc,
    atomic_write_bytes,
    export_docx,
    export_xlsx,
    index_to_col,
)
from onixos.security.permissions import SECURITY_DOMAINS, check_file_jail


def _confirm_and_check_jail(config, target: str, desc: str, confirm_fn, root) -> tuple:
    dom = str(getattr(config, "security_domain", "work") or "work").strip().lower()
    dom_meta = SECURITY_DOMAINS.get(dom, SECURITY_DOMAINS["work"])
    if dom_meta.get("readonly"):
        return False, "[NEGADO] gravacao bloqueada no dominio de seguranca '%s' (%s)" % (dom, dom_meta["desc"])
    jail_err = check_file_jail(config, target)
    if jail_err:
        return False, jail_err
    if confirm_fn is not None:
        ok = bool(confirm_fn(desc))
    else:
        from tkinter import messagebox

        ok = bool(
            messagebox.askyesno(
                "Onix Office - Confirmacao Zero-Trust",
                "Confirmar gravacao em disco:\n\n%s\n\nPermitir?" % desc,
                parent=root,
            )
        )
    if not ok:
        return False, "[CANCELADO] operacao cancelada pelo usuario"
    return True, ""


def build_office_suite(parent, root, config, palette=None, on_status=None, on_toast=None, attach_clip_fn=None):
    """Monta a interface completa do Onix Office Suite (Writer, Calc, Slides) dentro de `parent`."""
    import tkinter as tk
    from tkinter import filedialog, messagebox, simpledialog, ttk
    from onixos.shell.window_manager import PALETTE

    p = palette or PALETTE
    dom = str(getattr(config, "security_domain", "work") or "work").strip().lower()
    dom_meta = SECURITY_DOMAINS.get(dom, SECURITY_DOMAINS["work"])

    def status(msg: str) -> None:
        if on_status:
            on_status(msg)

    def toast(title: str, msg: str, lvl: str = "ok") -> None:
        if on_toast:
            on_toast(title, msg, lvl)

    def clip_attach(widget, readonly: bool = False) -> None:
        if attach_clip_fn:
            attach_clip_fn(widget, readonly=readonly)

    # Cabecalho Concept OS do Onix Office Suite
    suite_hdr = tk.Frame(parent, bg=p["taskbar"], height=34)
    suite_hdr.pack(fill=tk.X, side=tk.TOP)
    suite_hdr.pack_propagate(False)
    tk.Label(suite_hdr, text="<> ONIX OFFICE", bg=p["cyan"], fg="#05070E", font=("Segoe UI", 8, "bold"), padx=10, pady=2).pack(side=tk.LEFT, padx=(8, 8), pady=5)
    tk.Label(suite_hdr, text="CONCEPT SUITE  |  WRITER .DOCX  /  CALC .XLSX  /  SLIDES .HTML", bg=p["taskbar"], fg=p["muted"], font=("Consolas", 8, "bold")).pack(side=tk.LEFT)
    tk.Label(
        suite_hdr,
        text="DOM: %s%s" % (dom_meta["label"], " (RO)" if dom_meta["readonly"] else ""),
        bg=p["card"],
        fg=p.get(dom_meta["color_key"], p["cyan"]),
        font=("Consolas", 8, "bold"),
        padx=8,
        pady=2,
    ).pack(side=tk.RIGHT, padx=(4, 10), pady=5)
    tk.Label(suite_hdr, text="OFFLINE ZERO-TRUST", bg=p["card"], fg=p["emerald"], font=("Consolas", 7, "bold"), padx=7, pady=2).pack(side=tk.RIGHT, padx=2, pady=5)
    tk.Frame(parent, bg=p["border_active"], height=1).pack(fill=tk.X, side=tk.TOP)

    nb = ttk.Notebook(parent)
    nb.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)

    # =========================================================================
    # ABA 1: ONIX WRITER (PROCESSADOR DE TEXTO)
    # =========================================================================
    tab_writer = tk.Frame(nb, bg=p["win_bg"])
    nb.add(tab_writer, text="  Onix Writer (Documentos)  ")

    writer_state = {"doc": OnixWriterDoc.from_template("relatorio"), "path": ""}

    w_filebar = tk.Frame(tab_writer, bg=p["surface"])
    w_filebar.pack(fill=tk.X)

    w_fmtbar = tk.Frame(tab_writer, bg=p["card"])
    w_fmtbar.pack(fill=tk.X)

    w_paper_bg = tk.Frame(tab_writer, bg="#070C17")
    w_paper_bg.pack(fill=tk.BOTH, expand=True)

    w_scroll = ttk.Scrollbar(w_paper_bg, orient=tk.VERTICAL, style="Onix.Vertical.TScrollbar")
    w_scroll.pack(side=tk.RIGHT, fill=tk.Y)

    w_text = tk.Text(
        w_paper_bg,
        bg="#0D1424",
        fg=p["text"],
        insertbackground=p["cyan"],
        font=("Segoe UI", 11),
        wrap=tk.WORD,
        undo=True,
        maxundo=100,
        padx=36,
        pady=24,
        relief=tk.FLAT,
        spacing1=3,
        spacing3=4,
        yscrollcommand=w_scroll.set,
        selectbackground=p["cyan"],
        selectforeground="#060A14",
    )
    w_text.pack(fill=tk.BOTH, expand=True, padx=26, pady=12)
    w_scroll.configure(command=w_text.yview)
    clip_attach(w_text, readonly=False)

    w_text.tag_configure("bold", font=("Segoe UI", 11, "bold"))
    w_text.tag_configure("italic", font=("Segoe UI", 11, "italic"))
    w_text.tag_configure("underline", underline=True)
    w_text.tag_configure("h1", font=("Segoe UI", 18, "bold"), foreground=p["cyan"], spacing1=8, spacing3=6)
    w_text.tag_configure("h2", font=("Segoe UI", 14, "bold"), foreground=p["violet"], spacing1=6, spacing3=4)
    w_text.tag_configure("align_left", justify=tk.LEFT)
    w_text.tag_configure("align_center", justify=tk.CENTER)
    w_text.tag_configure("align_right", justify=tk.RIGHT)

    w_stats_lbl = tk.Label(tab_writer, text="", bg=p["surface"], fg=p["muted"], font=("Consolas", 8), anchor="w", padx=12, pady=3)
    w_stats_lbl.pack(fill=tk.X, side=tk.BOTTOM)

    def sync_writer_stats(_evt=None):
        writer_state["doc"].body = w_text.get("1.0", "end-1c")
        st = writer_state["doc"].stats()
        w_stats_lbl.configure(
            text="Palavras: %d  |  Caracteres: %d  |  Paragrafos: %d  |  Leitura: ~%d min  |  SHA-256: %s"
            % (st["words"], st["chars"], st["paragraphs"], st["reading_minutes"], st["sha256"][:12])
        )

    def apply_markdown_visual_tags():
        for tag in ("h1", "h2"):
            w_text.tag_remove(tag, "1.0", tk.END)
        lines = w_text.get("1.0", "end-1c").splitlines()
        for idx, ln in enumerate(lines, 1):
            if ln.startswith("# "):
                w_text.tag_add("h1", "%d.0" % idx, "%d.end" % idx)
            elif ln.startswith("## "):
                w_text.tag_add("h2", "%d.0" % idx, "%d.end" % idx)

    def load_writer_doc(doc: OnixWriterDoc, path: str = ""):
        writer_state["doc"] = doc
        writer_state["path"] = path
        w_text.delete("1.0", tk.END)
        w_text.insert("1.0", doc.body)
        apply_markdown_visual_tags()
        sync_writer_stats()
        status("Writer: %s" % (path or doc.title))

    def toggle_tag(tag_name: str):
        if not w_text.tag_ranges("sel"):
            return
        if tag_name in w_text.tag_names("sel.first"):
            w_text.tag_remove(tag_name, "sel.first", "sel.last")
        else:
            w_text.tag_add(tag_name, "sel.first", "sel.last")

    def apply_align(align_tag: str):
        line_start = w_text.index("insert linestart")
        line_end = w_text.index("insert lineend")
        for t in ("align_left", "align_center", "align_right"):
            w_text.tag_remove(t, line_start, line_end)
        w_text.tag_add(align_tag, line_start, line_end)

    def insert_prefix(prefix: str):
        line_start = w_text.index("insert linestart")
        w_text.insert(line_start, prefix)
        apply_markdown_visual_tags()
        sync_writer_stats()

    def writer_find_replace():
        find_s = simpledialog.askstring("Localizar e Substituir", "Localizar texto:", parent=root)
        if not find_s:
            return
        repl_s = simpledialog.askstring("Localizar e Substituir", "Substituir '%s' por:" % find_s, parent=root)
        if repl_s is None:
            return
        content = w_text.get("1.0", "end-1c")
        count = content.count(find_s)
        if count == 0:
            messagebox.showinfo("Localizar", "Nenhuma ocorrencia encontrada.", parent=root)
            return
        w_text.delete("1.0", tk.END)
        w_text.insert("1.0", content.replace(find_s, repl_s))
        apply_markdown_visual_tags()
        sync_writer_stats()
        toast("Onix Writer", "%d ocorrencia(s) substituidas." % count, "ok")

    def writer_open():
        fp = filedialog.askopenfilename(
            parent=root,
            title="Abrir Documento - Onix Writer",
            filetypes=[("Documentos Onix/Texto", "*.onixdoc *.md *.txt"), ("Todos", "*.*")],
        )
        if not fp:
            return
        jerr = check_file_jail(config, fp)
        if jerr:
            toast("Zero-Trust Jail", jerr, "error")
            return
        try:
            load_writer_doc(OnixWriterDoc.load(fp), fp)
        except Exception as exc:
            messagebox.showerror("Erro ao abrir", str(exc), parent=root)

    def writer_save(export_kind: str = "native"):
        writer_state["doc"].body = w_text.get("1.0", "end-1c")
        if export_kind == "docx":
            fp = filedialog.asksaveasfilename(parent=root, defaultextension=".docx", filetypes=[("Word OpenXML", "*.docx")])
        elif export_kind == "html":
            fp = filedialog.asksaveasfilename(parent=root, defaultextension=".html", filetypes=[("HTML Estilizado", "*.html")])
        else:
            fp = filedialog.asksaveasfilename(
                parent=root,
                initialfile=os.path.basename(writer_state["path"] or "documento.onixdoc"),
                defaultextension=".onixdoc",
                filetypes=[("Onix Document", "*.onixdoc"), ("Markdown", "*.md"), ("Texto", "*.txt")],
            )
        if not fp:
            return
        ok, err = _confirm_and_check_jail(config, fp, "gravar documento (%s) em %s" % (export_kind, fp), None, root)
        if not ok:
            toast("Onix Writer", err, "warn")
            return
        try:
            if export_kind == "docx":
                n = export_docx(writer_state["doc"], fp)
            elif export_kind == "html":
                n = atomic_write_bytes(fp, writer_state["doc"].to_html().encode("utf-8"))
            elif fp.lower().endswith(".onixdoc"):
                n = atomic_write_bytes(fp, writer_state["doc"].to_json_bytes())
                writer_state["path"] = fp
            else:
                n = atomic_write_bytes(fp, writer_state["doc"].body.encode("utf-8"))
                writer_state["path"] = fp
            status("Salvo: %s (%d bytes)" % (os.path.basename(fp), n))
            toast("Onix Writer", "Salvo com sucesso (%d bytes): %s" % (n, os.path.basename(fp)), "ok")
        except Exception as exc:
            messagebox.showerror("Erro ao salvar", str(exc), parent=root)

    # Controles Barra de Arquivo Writer
    tpl_var = tk.StringVar(value="relatorio")
    tk.Label(w_filebar, text="Modelo:", bg=p["surface"], fg=p["muted"], font=("Segoe UI", 8)).pack(side=tk.LEFT, padx=(8, 4), pady=5)
    tpl_cb = ttk.Combobox(w_filebar, textvariable=tpl_var, values=sorted(DOC_TEMPLATES), state="readonly", width=11)
    tpl_cb.pack(side=tk.LEFT, pady=5)
    tk.Button(w_filebar, text="Novo", command=lambda: load_writer_doc(OnixWriterDoc.from_template(tpl_var.get())), bg=p["card"], fg=p["cyan"], font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=8, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=3)
    tk.Button(w_filebar, text="Abrir", command=writer_open, bg=p["card"], fg=p["text"], font=("Segoe UI", 8), relief=tk.FLAT, padx=8, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=2)
    tk.Button(w_filebar, text="Salvar", command=lambda: writer_save("native"), bg=p["emerald"], fg="#060A14", font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=10, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=2)
    tk.Button(w_filebar, text="Exportar .DOCX", command=lambda: writer_save("docx"), bg=p["cyan"], fg="#060A14", font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=9, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=2)
    tk.Button(w_filebar, text="Exportar .HTML", command=lambda: writer_save("html"), bg=p["violet"], fg="#060A14", font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=9, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=2)

    # Controles Barra de Formatacao Writer
    font_var = tk.StringVar(value="Segoe UI")
    size_var = tk.StringVar(value="11")

    def update_writer_font(_evt=None):
        fam = font_var.get()
        sz = int(size_var.get())
        w_text.configure(font=(fam, sz))
        w_text.tag_configure("bold", font=(fam, sz, "bold"))
        w_text.tag_configure("italic", font=(fam, sz, "italic"))

    f_cb = ttk.Combobox(w_fmtbar, textvariable=font_var, values=("Segoe UI", "Georgia", "Consolas", "Calibri"), state="readonly", width=10)
    f_cb.pack(side=tk.LEFT, padx=(8, 3), pady=4)
    s_cb = ttk.Combobox(w_fmtbar, textvariable=size_var, values=("10", "11", "12", "14", "16", "20"), state="readonly", width=4)
    s_cb.pack(side=tk.LEFT, padx=(0, 6), pady=4)
    f_cb.bind("<<ComboboxSelected>>", update_writer_font)
    s_cb.bind("<<ComboboxSelected>>", update_writer_font)

    def insert_table_md():
        w_text.insert(tk.INSERT, "\n| Coluna 1 | Coluna 2 | Status |\n| --- | --- | --- |\n| Item A | 100 | OK |\n")
        sync_writer_stats()

    for lbl, fn in (
        ("B", lambda: toggle_tag("bold")),
        ("I", lambda: toggle_tag("italic")),
        ("U", lambda: toggle_tag("underline")),
        ("H1", lambda: insert_prefix("# ")),
        ("H2", lambda: insert_prefix("## ")),
        ("Lista", lambda: insert_prefix("- ")),
        ("Check", lambda: insert_prefix("- [ ] ")),
        ("Tabela", insert_table_md),
        ("Esq", lambda: apply_align("align_left")),
        ("Centro", lambda: apply_align("align_center")),
        ("Dir", lambda: apply_align("align_right")),
        ("Substituir", writer_find_replace),
        ("Desfazer", lambda: w_text.event_generate("<<Undo>>")),
        ("Refazer", lambda: w_text.event_generate("<<Redo>>")),
    ):
        tk.Button(w_fmtbar, text=lbl, command=fn, bg=p["surface"], fg=p["text"], font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=7, pady=2, cursor="hand2").pack(side=tk.LEFT, padx=2, pady=3)

    w_text.bind("<KeyRelease>", lambda _e: (apply_markdown_visual_tags(), sync_writer_stats()))
    load_writer_doc(writer_state["doc"])

    # =========================================================================
    # ABA 2: ONIX CALC (PLANILHAS COM MOTOR DE FORMULAS + GRAFICO + XLSX)
    # =========================================================================
    tab_calc = tk.Frame(nb, bg=p["win_bg"])
    nb.add(tab_calc, text="  Onix Calc (Planilhas)  ")

    ROWS, COLS = 18, 8
    calc_state = {
        "sheet": OnixCalcSheet.from_template("benchmark_so"),
        "active_ref": "A1",
        "cell_clip": {"mode": "", "ref": "", "value": ""},
    }

    c_bar = tk.Frame(tab_calc, bg=p["surface"])
    c_bar.pack(fill=tk.X)

    c_fxbar = tk.Frame(tab_calc, bg=p["card"])
    c_fxbar.pack(fill=tk.X)

    c_quickfx = tk.Frame(tab_calc, bg=p["surface"])
    c_quickfx.pack(fill=tk.X)
    tk.Label(c_quickfx, text="Formulas rapidas:", bg=p["surface"], fg=p["muted"], font=("Segoe UI", 7, "bold")).pack(side=tk.LEFT, padx=(8, 4), pady=2)
    for flbl, ftpl in (
        ("SOMA", "=SOMA(B2:B11)"),
        ("MEDIA", "=ARRED(MEDIA(B2:F2),1)"),
        ("SE", '=SE(G2>=9,"ELITE","ALTO")'),
        ("CONTSE", '=CONTSE(H2:H11,"ELITE")'),
        ("SOMASE", '=SOMASE(H2:H11,"ELITE",G2:G11)'),
        ("PROCV", '=PROCV("Onix OS",A2:G11,7)'),
        ("PROCX", '=PROCX(MAX(G2:G11),G2:G11,A2:A11,"N/D")'),
        ("SEERRO", '=SEERRO(B2/C2,0)'),
    ):
        tk.Button(
            c_quickfx,
            text=flbl,
            command=lambda t=ftpl: (fx_var.set(t), fx_entry.focus_set()),
            bg=p["card"],
            fg=p["cyan"],
            font=("Consolas", 7, "bold"),
            relief=tk.FLAT,
            padx=6,
            pady=1,
            cursor="hand2",
        ).pack(side=tk.LEFT, padx=2, pady=2)

    active_ref_lbl = tk.Label(c_fxbar, text="A1", bg=p["title_active"], fg=p["cyan"], font=("Consolas", 9, "bold"), width=5, pady=4)
    active_ref_lbl.pack(side=tk.LEFT, padx=(8, 4), pady=4)
    tk.Label(c_fxbar, text="fx", bg=p["card"], fg=p["violet"], font=("Segoe UI", 9, "italic", "bold")).pack(side=tk.LEFT, padx=(2, 4))

    fx_var = tk.StringVar()
    fx_entry = tk.Entry(c_fxbar, textvariable=fx_var, bg="#050912", fg=p["text"], insertbackground=p["cyan"], font=("Consolas", 10), relief=tk.FLAT, highlightthickness=1, highlightbackground=p["cyan"])
    fx_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=4, pady=4, ipady=3)
    clip_attach(fx_entry, readonly=False)

    grid_wrap = tk.Frame(tab_calc, bg=p["win_bg"])
    grid_wrap.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)

    cell_widgets = {}

    # Cabecalhos de colunas A..G
    tk.Label(grid_wrap, text="", bg=p["surface"], width=4).grid(row=0, column=0, sticky="nsew", padx=1, pady=1)
    for c_idx in range(COLS):
        col_name = index_to_col(c_idx)
        tk.Label(grid_wrap, text=col_name, bg=p["title_active"], fg=p["cyan"], font=("Consolas", 9, "bold"), pady=4).grid(row=0, column=c_idx + 1, sticky="nsew", padx=1, pady=1)
        grid_wrap.columnconfigure(c_idx + 1, weight=1)

    def select_cell(ref: str):
        prev = calc_state["active_ref"]
        if prev in cell_widgets:
            cell_widgets[prev].configure(highlightbackground=p["border_inactive"], highlightthickness=1)
        calc_state["active_ref"] = ref
        active_ref_lbl.configure(text=ref)
        fx_var.set(calc_state["sheet"].cells.get(ref, ""))
        if ref in cell_widgets:
            cell_widgets[ref].configure(highlightbackground=p["cyan"], highlightthickness=2)

    def refresh_calc_grid():
        evaluated = calc_state["sheet"].evaluate_all()
        summary_rows = set()
        for r_i in range(2, ROWS + 1):
            a_txt = str(evaluated.get("A%d" % r_i, "")).strip().upper()
            if a_txt in ("TOTAL", "MEDIA", "MEDIA GERAL", "MEDIANA", "MAXIMO", "MINIMO"):
                summary_rows.add(r_i)

        for ref, lbl in cell_widgets.items():
            raw = calc_state["sheet"].cells.get(ref, "")
            val = evaluated.get(ref, "")
            txt = "" if val == "" else str(val)
            up = txt.strip().upper()
            r_num = int("".join(ch for ch in ref if ch.isdigit()) or "1")
            bg = p["card"] if (r_num == 1 or r_num in summary_rows) else ("#080D1B" if r_num % 2 == 0 else "#0B1122")
            fg = p["text"]
            if txt.startswith("#"):
                bg, fg = "#2B1018", p["crimson"]
            elif up in ("ELITE", "OK", "ATINGIDO", "DENTRO", "EXCELENTE"):
                bg, fg = "#0B2A22", p["emerald"]
            elif up in ("ESTOURO", "RISCO", "ABAIXO", "CRITICO"):
                bg, fg = "#2B1018", p["crimson"]
            elif up in ("ALTO", "ACIMA"):
                bg, fg = "#102432", p["cyan"]
            elif raw.startswith("="):
                fg = p["emerald"]
            lbl.configure(text=txt, fg=fg, bg=bg)
        select_cell(calc_state["active_ref"])

    def commit_formula(_evt=None):
        ref = calc_state["active_ref"]
        calc_state["sheet"].set_cell(ref, fx_var.get().strip())
        refresh_calc_grid()
        status("Calc: %s atualizado" % ref)

    fx_entry.bind("<Return>", commit_formula)

    for r_idx in range(1, ROWS + 1):
        tk.Label(grid_wrap, text=str(r_idx), bg=p["title_active"], fg=p["muted"], font=("Consolas", 8, "bold"), width=4).grid(row=r_idx, column=0, sticky="nsew", padx=1, pady=1)
        grid_wrap.rowconfigure(r_idx, weight=1)
        for c_idx in range(COLS):
            ref = "%s%d" % (index_to_col(c_idx), r_idx)
            cell_lbl = tk.Label(
                grid_wrap,
                text="",
                bg="#080E1B" if r_idx > 1 else p["card"],
                fg=p["text"],
                font=("Consolas", 9, "bold" if r_idx == 1 else "normal"),
                anchor="w",
                padx=6,
                highlightthickness=1,
                highlightbackground=p["border_inactive"],
                cursor="hand2",
            )
            cell_lbl.grid(row=r_idx, column=c_idx + 1, sticky="nsew", padx=1, pady=1)
            cell_lbl.bind("<Button-1>", lambda _e, r=ref: (select_cell(r), fx_entry.focus_set()))
            cell_widgets[ref] = cell_lbl

    def calc_copy_cell():
        ref = calc_state["active_ref"]
        val = calc_state["sheet"].cells.get(ref, "")
        calc_state["cell_clip"] = {"mode": "copy", "ref": ref, "value": val}
        root.clipboard_clear()
        root.clipboard_append(val)
        status("Calc: celula %s copiada" % ref)

    def calc_cut_cell():
        ref = calc_state["active_ref"]
        val = calc_state["sheet"].cells.get(ref, "")
        calc_state["cell_clip"] = {"mode": "cut", "ref": ref, "value": val}
        root.clipboard_clear()
        root.clipboard_append(val)
        status("Calc: celula %s recortada" % ref)

    def calc_paste_cell():
        ref = calc_state["active_ref"]
        cc = calc_state["cell_clip"]
        if cc["mode"]:
            calc_state["sheet"].set_cell(ref, cc["value"])
            if cc["mode"] == "cut" and cc["ref"] != ref:
                calc_state["sheet"].set_cell(cc["ref"], "")
                cc["mode"] = ""
            refresh_calc_grid()
            status("Calc: colado em %s" % ref)

    def calc_autosum():
        ref = calc_state["active_ref"]
        col_ch = "".join(c for c in ref if c.isalpha()) or "B"
        row_n = int("".join(c for c in ref if c.isdigit()) or "2")
        if row_n <= 2:
            return
        formula = "=SOMA(%s2:%s%d)" % (col_ch, col_ch, row_n - 1)
        calc_state["sheet"].set_cell(ref, formula)
        refresh_calc_grid()
        status("Calc: AutoSoma inserida em %s (%s)" % (ref, formula))

    def calc_sort(descending: bool = False):
        ref = calc_state["active_ref"]
        col_ch = "".join(c for c in ref if c.isalpha()) or "A"
        moved = calc_state["sheet"].sort_by_column(col_ch, start_row=2, descending=descending)
        refresh_calc_grid()
        order_lbl = "Z->A" if descending else "A->Z"
        status("Calc: %d linha(s) ordenadas por coluna %s (%s)" % (moved, col_ch, order_lbl))

    def calc_show_chart():
        evaluated = calc_state["sheet"].evaluate_all()
        # Prefere coluna G (Media) se numerica, senao usa coluna B
        val_col = "G" if isinstance(evaluated.get("G2", ""), (int, float)) else "B"
        val_title = str(evaluated.get("%s1" % val_col, val_col))
        pairs = []
        for r_idx in range(2, ROWS + 1):
            label = str(evaluated.get("A%d" % r_idx, "")).strip()
            if not label or label.upper() in ("TOTAL", "MEDIA", "MEDIA GERAL", "MEDIANA", "MAXIMO", "MINIMO"):
                continue
            val = evaluated.get("%s%d" % (val_col, r_idx), "")
            if isinstance(val, (int, float)):
                pairs.append((label[:16], float(val)))
        if not pairs:
            messagebox.showinfo("Grafico Onix Calc", "Preencha rotulos na coluna A e valores numericos na coluna B ou G (linhas 2+).", parent=root)
            return
        chart_win = tk.Toplevel(root)
        chart_win.title("Onix Calc - Grafico (%s)" % calc_state["sheet"].title)
        chart_win.geometry("720x440")
        chart_win.configure(bg=p["win_bg"])
        mode_state = {"horizontal": len(pairs) > 6}

        top_c = tk.Frame(chart_win, bg=p["surface"], padx=10, pady=6)
        top_c.pack(fill=tk.X)
        tk.Label(top_c, text="%s (%s por %s)" % (calc_state["sheet"].title, val_title, evaluated.get("A1", "A")), bg=p["surface"], fg=p["cyan"], font=("Segoe UI", 9, "bold")).pack(side=tk.LEFT)

        cv = tk.Canvas(chart_win, bg="#050912", highlightthickness=0)
        cv.pack(fill=tk.BOTH, expand=True, padx=14, pady=12)

        def draw_chart(_evt=None):
            cv.delete("all")
            w = max(560, cv.winfo_width() or 680)
            h = max(300, cv.winfo_height() or 360)
            max_v = max(abs(v) for _, v in pairs) or 1.0
            colors = (p["cyan"], p["emerald"], p["violet"], p["amber"])
            if mode_state["horizontal"]:
                row_h = max(20, int((h - 40) / max(1, len(pairs))))
                for i, (lbl, val) in enumerate(pairs):
                    y0 = 20 + i * row_h
                    bar_len = int((abs(val) / max_v) * (w - 220))
                    col = p["emerald"] if lbl.lower().startswith("onix") else colors[i % len(colors)]
                    cv.create_text(132, y0 + row_h // 2, text=lbl, fill=p["text"], font=("Segoe UI", 8, "bold"), anchor="e")
                    cv.create_rectangle(142, y0 + 3, 142 + max(4, bar_len), y0 + row_h - 5, fill=col, outline="")
                    cv.create_text(150 + bar_len, y0 + row_h // 2, text="%.1f" % val, fill=p["cyan"], font=("Consolas", 8, "bold"), anchor="w")
            else:
                bar_w = max(32, int((w - 90) / max(1, len(pairs))) - 14)
                base_y = h - 46
                for i, (lbl, val) in enumerate(pairs):
                    x0 = 42 + i * (bar_w + 14)
                    bh = int((abs(val) / max_v) * (base_y - 36))
                    y0 = base_y - bh
                    col = p["emerald"] if lbl.lower().startswith("onix") else colors[i % len(colors)]
                    cv.create_rectangle(x0, y0, x0 + bar_w, base_y, fill=col, outline="")
                    cv.create_text(x0 + bar_w // 2, y0 - 11, text="%.1f" % val, fill=p["text"], font=("Consolas", 8, "bold"))
                    cv.create_text(x0 + bar_w // 2, base_y + 14, text=lbl[:10], fill=p["muted"], font=("Segoe UI", 7))
                cv.create_line(28, base_y, w - 24, base_y, fill=p["muted"], width=1)

        def toggle_chart_mode():
            mode_state["horizontal"] = not mode_state["horizontal"]
            draw_chart()

        tk.Button(top_c, text="Alternar Colunas / Barras", command=toggle_chart_mode, bg=p["card"], fg=p["text"], font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=9, pady=2, cursor="hand2").pack(side=tk.RIGHT)
        cv.bind("<Configure>", draw_chart)
        chart_win.after(40, draw_chart)

    def calc_open():
        fp = filedialog.askopenfilename(parent=root, title="Abrir Planilha", filetypes=[("Planilhas Onix/CSV", "*.onixsheet *.csv"), ("Todos", "*.*")])
        if not fp:
            return
        jerr = check_file_jail(config, fp)
        if jerr:
            toast("Zero-Trust Jail", jerr, "error")
            return
        try:
            calc_state["sheet"] = OnixCalcSheet.load(fp)
            refresh_calc_grid()
            status("Planilha aberta: %s" % os.path.basename(fp))
        except Exception as exc:
            messagebox.showerror("Erro ao abrir", str(exc), parent=root)

    def calc_save(kind: str = "native"):
        if kind == "xlsx":
            fp = filedialog.asksaveasfilename(parent=root, defaultextension=".xlsx", filetypes=[("Excel OpenXML", "*.xlsx")])
        elif kind == "csv":
            fp = filedialog.asksaveasfilename(parent=root, defaultextension=".csv", filetypes=[("CSV", "*.csv")])
        else:
            fp = filedialog.asksaveasfilename(parent=root, defaultextension=".onixsheet", filetypes=[("Onix Sheet", "*.onixsheet")])
        if not fp:
            return
        ok, err = _confirm_and_check_jail(config, fp, "gravar planilha (%s) em %s" % (kind, fp), None, root)
        if not ok:
            toast("Onix Calc", err, "warn")
            return
        try:
            if kind == "xlsx":
                n = export_xlsx(calc_state["sheet"], fp)
            elif kind == "csv":
                n = atomic_write_bytes(fp, calc_state["sheet"].to_csv_bytes())
            else:
                n = atomic_write_bytes(fp, calc_state["sheet"].to_json_bytes())
            toast("Onix Calc", "Salvo (%d bytes): %s" % (n, os.path.basename(fp)), "ok")
        except Exception as exc:
            messagebox.showerror("Erro ao salvar", str(exc), parent=root)

    stpl_var = tk.StringVar(value="benchmark_so")
    tk.Label(c_bar, text="Modelo:", bg=p["surface"], fg=p["muted"], font=("Segoe UI", 8)).pack(side=tk.LEFT, padx=(8, 4), pady=5)
    ttk.Combobox(c_bar, textvariable=stpl_var, values=sorted(SHEET_TEMPLATES), state="readonly", width=13).pack(side=tk.LEFT, pady=5)
    tk.Button(c_bar, text="Nova", command=lambda: (calc_state.__setitem__("sheet", OnixCalcSheet.from_template(stpl_var.get())), refresh_calc_grid()), bg=p["card"], fg=p["cyan"], font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=7, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=2)
    tk.Button(c_bar, text="Abrir", command=calc_open, bg=p["card"], fg=p["text"], font=("Segoe UI", 8), relief=tk.FLAT, padx=7, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=2)
    tk.Button(c_bar, text="Salvar", command=lambda: calc_save("native"), bg=p["emerald"], fg="#060A14", font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=8, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=2)
    tk.Button(c_bar, text=".XLSX", command=lambda: calc_save("xlsx"), bg=p["cyan"], fg="#060A14", font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=8, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=2)
    tk.Button(c_bar, text=".CSV", command=lambda: calc_save("csv"), bg=p["card"], fg=p["text"], font=("Segoe UI", 8), relief=tk.FLAT, padx=7, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=2)
    tk.Button(c_bar, text="AutoSoma", command=calc_autosum, bg=p["card"], fg=p["emerald"], font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=7, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=2)
    tk.Button(c_bar, text="A-Z", command=lambda: calc_sort(False), bg=p["card"], fg=p["text"], font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=6, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=1)
    tk.Button(c_bar, text="Z-A", command=lambda: calc_sort(True), bg=p["card"], fg=p["text"], font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=6, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=1)
    tk.Button(c_bar, text="Grafico", command=calc_show_chart, bg=p["violet"], fg="#060A14", font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=8, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=3)

    for cl, cf in (("Copiar", calc_copy_cell), ("Recortar", calc_cut_cell), ("Colar", calc_paste_cell)):
        tk.Button(c_fxbar, text=cl, command=cf, bg=p["surface"], fg=p["text"], font=("Segoe UI", 8), relief=tk.FLAT, padx=7, pady=2, cursor="hand2").pack(side=tk.RIGHT, padx=2, pady=4)
    tk.Button(c_fxbar, text="Aplicar", command=commit_formula, bg=p["emerald"], fg="#060A14", font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=9, pady=2, cursor="hand2").pack(side=tk.RIGHT, padx=3, pady=4)

    refresh_calc_grid()

    # =========================================================================
    # ABA 3: ONIX SLIDES / IMPRESS (APRESENTACOES + TELA CHEIA F5 + HTML)
    # =========================================================================
    tab_slides = tk.Frame(nb, bg=p["win_bg"])
    nb.add(tab_slides, text="  Onix Slides (Apresentacoes)  ")

    deck_state = {"deck": OnixSlidesDeck.from_template("pitch"), "idx": 0}

    s_bar = tk.Frame(tab_slides, bg=p["surface"])
    s_bar.pack(fill=tk.X)

    s_body = tk.Frame(tab_slides, bg=p["win_bg"])
    s_body.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)

    s_left = tk.Frame(s_body, bg=p["surface"], width=190)
    s_left.pack(side=tk.LEFT, fill=tk.Y, padx=(0, 6))
    s_left.pack_propagate(False)

    s_right = tk.Frame(s_body, bg=p["surface"], width=270)
    s_right.pack(side=tk.RIGHT, fill=tk.Y, padx=(6, 0))
    s_right.pack_propagate(False)

    s_canvas = tk.Canvas(s_body, bg="#050912", highlightthickness=1, highlightbackground=p["border_inactive"])
    s_canvas.pack(fill=tk.BOTH, expand=True)

    s_list = tk.Listbox(s_left, bg=p["card"], fg=p["text"], selectbackground=p["cyan"], selectforeground="#060A14", font=("Segoe UI", 9), relief=tk.FLAT, bd=0)
    s_list.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)

    st_var = tk.StringVar()
    ssub_var = tk.StringVar()
    slay_var = tk.StringVar(value="bullets")
    stheme_var = tk.StringVar(value=deck_state["deck"].theme)

    tk.Label(s_right, text="EDITOR DO SLIDE", bg=p["surface"], fg=p["cyan"], font=("Segoe UI", 8, "bold"), padx=10, pady=6).pack(anchor="w")
    tk.Label(s_right, text="Titulo:", bg=p["surface"], fg=p["muted"], font=("Segoe UI", 8), padx=10).pack(anchor="w")
    e_st = tk.Entry(s_right, textvariable=st_var, bg=p["card"], fg=p["text"], font=("Segoe UI", 9), relief=tk.FLAT)
    e_st.pack(fill=tk.X, padx=10, pady=3, ipady=3)
    clip_attach(e_st, readonly=False)

    tk.Label(s_right, text="Subtitulo:", bg=p["surface"], fg=p["muted"], font=("Segoe UI", 8), padx=10).pack(anchor="w")
    e_sub = tk.Entry(s_right, textvariable=ssub_var, bg=p["card"], fg=p["text"], font=("Segoe UI", 9), relief=tk.FLAT)
    e_sub.pack(fill=tk.X, padx=10, pady=3, ipady=3)
    clip_attach(e_sub, readonly=False)

    tk.Label(s_right, text="Layout / Tema:", bg=p["surface"], fg=p["muted"], font=("Segoe UI", 8), padx=10).pack(anchor="w", pady=(4, 0))
    row_lt = tk.Frame(s_right, bg=p["surface"])
    row_lt.pack(fill=tk.X, padx=10, pady=3)
    cb_lay = ttk.Combobox(row_lt, textvariable=slay_var, values=("cover", "bullets"), state="readonly", width=9)
    cb_lay.pack(side=tk.LEFT, padx=(0, 4))
    cb_thm = ttk.Combobox(row_lt, textvariable=stheme_var, values=sorted(DECK_THEMES), state="readonly", width=9)
    cb_thm.pack(side=tk.LEFT)

    tk.Label(s_right, text="Topicos (1 por linha):", bg=p["surface"], fg=p["muted"], font=("Segoe UI", 8), padx=10).pack(anchor="w", pady=(4, 0))
    s_bullets_txt = tk.Text(s_right, bg=p["card"], fg=p["text"], font=("Consolas", 9), relief=tk.FLAT, padx=8, pady=6, wrap=tk.WORD)
    s_bullets_txt.pack(fill=tk.BOTH, expand=True, padx=10, pady=(3, 8))
    clip_attach(s_bullets_txt, readonly=False)

    def render_slide_on_canvas(cv, deck: OnixSlidesDeck, idx: int):
        cv.delete("all")
        if not deck.slides:
            return
        sl = deck.slides[max(0, min(idx, len(deck.slides) - 1))]
        th = DECK_THEMES.get(deck.theme, DECK_THEMES["cyber"])
        w = max(420, cv.winfo_width() or 540)
        h = max(260, cv.winfo_height() or 360)
        cv.configure(bg=th["bg"])
        cv.create_rectangle(14, 14, w - 14, h - 14, outline=th["accent"], width=2)
        cv.create_rectangle(14, 14, w - 14, 20, fill=th["accent"], outline="")
        if sl.get("layout") == "cover":
            cv.create_text(w // 2, int(h * 0.40), text=sl.get("title", ""), fill=th["accent"], font=("Segoe UI", 20, "bold"), width=w - 70, justify=tk.CENTER)
            cv.create_text(w // 2, int(h * 0.56), text=sl.get("subtitle", ""), fill=th["muted"], font=("Segoe UI", 12), width=w - 80, justify=tk.CENTER)
        else:
            cv.create_text(36, 44, text=sl.get("title", ""), fill=th["accent"], font=("Segoe UI", 16, "bold"), anchor="nw", width=w - 72)
            cv.create_text(36, 80, text=sl.get("subtitle", ""), fill=th["muted"], font=("Segoe UI", 10), anchor="nw", width=w - 72)
            y_cur = 122
            for b in sl.get("bullets", []):
                if str(b).strip():
                    cv.create_text(44, y_cur, text="*  " + str(b), fill=th["fg"], font=("Segoe UI", 11), anchor="nw", width=w - 84)
                    y_cur += 34
        cv.create_text(w - 28, h - 24, text="Slide %d / %d" % (idx + 1, len(deck.slides)), fill=th["muted"], font=("Consolas", 8), anchor="se")

    def sync_slide_list():
        s_list.delete(0, tk.END)
        for i, sl in enumerate(deck_state["deck"].slides, 1):
            s_list.insert(tk.END, "%d. %s" % (i, (sl.get("title") or "Slide")[:20]))
        idx = max(0, min(deck_state["idx"], len(deck_state["deck"].slides) - 1))
        deck_state["idx"] = idx
        if deck_state["deck"].slides:
            s_list.selection_set(idx)
            sl = deck_state["deck"].slides[idx]
            st_var.set(sl.get("title", ""))
            ssub_var.set(sl.get("subtitle", ""))
            slay_var.set(sl.get("layout", "bullets"))
            stheme_var.set(deck_state["deck"].theme)
            s_bullets_txt.delete("1.0", tk.END)
            s_bullets_txt.insert("1.0", "\n".join(sl.get("bullets", [])))
            render_slide_on_canvas(s_canvas, deck_state["deck"], idx)

    def apply_slide_edits(_evt=None):
        deck = deck_state["deck"]
        if not deck.slides:
            return
        idx = deck_state["idx"]
        deck.theme = stheme_var.get()
        deck.slides[idx] = {
            "layout": slay_var.get(),
            "title": st_var.get(),
            "subtitle": ssub_var.get(),
            "bullets": [ln for ln in s_bullets_txt.get("1.0", "end-1c").splitlines() if ln.strip()],
        }
        render_slide_on_canvas(s_canvas, deck, idx)

    for w_ev in (e_st, e_sub, s_bullets_txt):
        w_ev.bind("<KeyRelease>", apply_slide_edits)
    cb_lay.bind("<<ComboboxSelected>>", apply_slide_edits)
    cb_thm.bind("<<ComboboxSelected>>", apply_slide_edits)
    s_list.bind("<<ListboxSelect>>", lambda _e: (deck_state.__setitem__("idx", s_list.curselection()[0]), sync_slide_list()) if s_list.curselection() else None)
    s_canvas.bind("<Configure>", lambda _e: render_slide_on_canvas(s_canvas, deck_state["deck"], deck_state["idx"]))

    def slide_add():
        deck_state["deck"].slides.append({"layout": "bullets", "title": "Novo Slide", "subtitle": "Subtitulo", "bullets": ["Topico 1", "Topico 2"]})
        deck_state["idx"] = len(deck_state["deck"].slides) - 1
        sync_slide_list()

    def slide_dup():
        sl = dict(deck_state["deck"].slides[deck_state["idx"]])
        sl["bullets"] = list(sl.get("bullets", []))
        deck_state["deck"].slides.insert(deck_state["idx"] + 1, sl)
        deck_state["idx"] += 1
        sync_slide_list()

    def slide_del():
        if len(deck_state["deck"].slides) <= 1:
            return
        deck_state["deck"].slides.pop(deck_state["idx"])
        deck_state["idx"] = max(0, deck_state["idx"] - 1)
        sync_slide_list()

    def slide_move(delta: int):
        slides = deck_state["deck"].slides
        idx = deck_state["idx"]
        tgt = idx + delta
        if 0 <= tgt < len(slides):
            slides[idx], slides[tgt] = slides[tgt], slides[idx]
            deck_state["idx"] = tgt
            sync_slide_list()

    def slide_present():
        apply_slide_edits()
        pres = tk.Toplevel(root)
        pres.title("Apresentacao - %s" % deck_state["deck"].title)
        pres.attributes("-fullscreen", True)
        p_cv = tk.Canvas(pres, highlightthickness=0)
        p_cv.pack(fill=tk.BOTH, expand=True)
        cur = {"i": deck_state["idx"]}

        def draw_p(_e=None):
            render_slide_on_canvas(p_cv, deck_state["deck"], cur["i"])

        def nav(delta: int):
            cur["i"] = (cur["i"] + delta) % len(deck_state["deck"].slides)
            draw_p()

        pres.bind("<Right>", lambda _e: nav(1))
        pres.bind("<space>", lambda _e: nav(1))
        pres.bind("<Left>", lambda _e: nav(-1))
        pres.bind("<Escape>", lambda _e: pres.destroy())
        p_cv.bind("<Configure>", draw_p)
        pres.after(50, draw_p)

    def slide_save(kind: str = "native"):
        apply_slide_edits()
        if kind == "html":
            fp = filedialog.asksaveasfilename(parent=root, defaultextension=".html", filetypes=[("Apresentacao HTML", "*.html")])
        else:
            fp = filedialog.asksaveasfilename(parent=root, defaultextension=".onixdeck", filetypes=[("Onix Deck", "*.onixdeck")])
        if not fp:
            return
        ok, err = _confirm_and_check_jail(config, fp, "gravar apresentacao (%s) em %s" % (kind, fp), None, root)
        if not ok:
            toast("Onix Slides", err, "warn")
            return
        try:
            data = deck_state["deck"].to_html_slideshow().encode("utf-8") if kind == "html" else deck_state["deck"].to_json_bytes()
            n = atomic_write_bytes(fp, data)
            toast("Onix Slides", "Salvo (%d bytes): %s" % (n, os.path.basename(fp)), "ok")
        except Exception as exc:
            messagebox.showerror("Erro ao salvar", str(exc), parent=root)

    dtpl_var = tk.StringVar(value="pitch")
    tk.Label(s_bar, text="Modelo:", bg=p["surface"], fg=p["muted"], font=("Segoe UI", 8)).pack(side=tk.LEFT, padx=(8, 4), pady=5)
    ttk.Combobox(s_bar, textvariable=dtpl_var, values=sorted(DECK_TEMPLATES), state="readonly", width=9).pack(side=tk.LEFT, pady=5)
    tk.Button(s_bar, text="Novo", command=lambda: (deck_state.__setitem__("deck", OnixSlidesDeck.from_template(dtpl_var.get())), deck_state.__setitem__("idx", 0), sync_slide_list()), bg=p["card"], fg=p["cyan"], font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=8, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=3)
    tk.Button(s_bar, text="+ Slide", command=slide_add, bg=p["card"], fg=p["text"], font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=8, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=2)
    tk.Button(s_bar, text="Duplicar", command=slide_dup, bg=p["card"], fg=p["text"], font=("Segoe UI", 8), relief=tk.FLAT, padx=8, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=2)
    tk.Button(s_bar, text="Subir", command=lambda: slide_move(-1), bg=p["card"], fg=p["text"], font=("Segoe UI", 8), relief=tk.FLAT, padx=6, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=1)
    tk.Button(s_bar, text="Descer", command=lambda: slide_move(1), bg=p["card"], fg=p["text"], font=("Segoe UI", 8), relief=tk.FLAT, padx=6, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=1)
    tk.Button(s_bar, text="Excluir", command=slide_del, bg=p["card"], fg=p["crimson"], font=("Segoe UI", 8), relief=tk.FLAT, padx=8, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=2)
    tk.Button(s_bar, text="Salvar", command=lambda: slide_save("native"), bg=p["emerald"], fg="#060A14", font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=9, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=3)
    tk.Button(s_bar, text="Exportar .HTML", command=lambda: slide_save("html"), bg=p["violet"], fg="#060A14", font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=9, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=2)
    tk.Button(s_bar, text="Apresentar (F5)", command=slide_present, bg=p["cyan"], fg="#060A14", font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=10, pady=3, cursor="hand2").pack(side=tk.RIGHT, padx=8, pady=5)

    sync_slide_list()
    return nb


def run_standalone_office(config) -> int:
    try:
        import tkinter as tk
        from tkinter import ttk
        from onixos.shell.window_manager import PALETTE
    except Exception as exc:
        print("[ERRO] Interface grafica do Onix Office indisponivel: %s" % exc)
        return 1

    try:
        root = tk.Tk()
    except Exception as exc:
        print("[ERRO] Nao foi possivel abrir janela grafica (DISPLAY/RDP/WSLg): %s" % exc)
        return 1

    root.title("Onix Office // Concept Suite - %s v%s" % (config.system_name, config.version))
    sw = max(800, root.winfo_screenwidth() or 1280)
    sh = max(600, root.winfo_screenheight() or 720)
    init_w = min(1200, max(820, sw - 48))
    init_h = min(740, max(540, sh - 76))
    root.geometry("%dx%d" % (init_w, init_h))
    root.configure(bg=PALETTE["win_bg"])
    style = ttk.Style()
    try:
        style.theme_use("clam")
    except Exception:
        pass
    style.configure("TNotebook", background=PALETTE["win_bg"], borderwidth=0)
    style.configure("TNotebook.Tab", background=PALETTE["card"], foreground=PALETTE["muted"], padding=[14, 7], font=("Segoe UI", 9, "bold"))
    style.map("TNotebook.Tab", background=[("selected", PALETTE["title_active"])], foreground=[("selected", PALETTE["cyan"])])
    style.configure("TCombobox", fieldbackground=PALETTE["card"], background=PALETTE["card"], foreground=PALETTE["text"])
    build_office_suite(root, root, config, palette=PALETTE)
    root.mainloop()
    return 0
