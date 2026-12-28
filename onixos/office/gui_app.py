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
    col_to_index,
    export_deck_pdf,
    export_doc_pdf,
    export_docx,
    export_pptx,
    export_sheet_pdf,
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
    tk.Label(suite_hdr, text="CONCEPT SUITE PRO  |  .DOCX / .XLSX / .PPTX / .PDF / VAULT .ENC", bg=p["taskbar"], fg=p["muted"], font=("Consolas", 8, "bold")).pack(side=tk.LEFT)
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
    ai_btn = tk.Button(suite_hdr, text="IA Zero-Trust (Ctrl+J)", bg=p["violet"], fg="#05070E", font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=9, pady=2, cursor="hand2")
    ai_btn.pack(side=tk.RIGHT, padx=4, pady=5)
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

    # Barra lateral Sumario / Outline do Writer
    w_outline_box = tk.Frame(w_paper_bg, bg=p["surface"], width=185)
    w_outline_box.pack(side=tk.LEFT, fill=tk.Y, padx=(6, 0), pady=10)
    w_outline_box.pack_propagate(False)
    tk.Label(w_outline_box, text="SUMARIO (OUTLINE)", bg=p["surface"], fg=p["cyan"], font=("Segoe UI", 8, "bold"), padx=8, pady=6).pack(anchor="w")
    w_outline_lb = tk.Listbox(w_outline_box, bg=p["card"], fg=p["text"], selectbackground=p["cyan"], selectforeground="#05070E", font=("Segoe UI", 8), relief=tk.FLAT, bd=0)
    w_outline_lb.pack(fill=tk.BOTH, expand=True, padx=6, pady=(0, 6))
    w_outline_lines = []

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
        w_outline_lb.delete(0, tk.END)
        w_outline_lines.clear()
        lines = w_text.get("1.0", "end-1c").splitlines()
        for idx, ln in enumerate(lines, 1):
            if ln.startswith("# "):
                w_text.tag_add("h1", "%d.0" % idx, "%d.end" % idx)
                w_outline_lb.insert(tk.END, ln[2:].strip()[:24])
                w_outline_lines.append(idx)
            elif ln.startswith("## "):
                w_text.tag_add("h2", "%d.0" % idx, "%d.end" % idx)
                w_outline_lb.insert(tk.END, "  " + ln[3:].strip()[:22])
                w_outline_lines.append(idx)
            elif ln.startswith("### "):
                w_outline_lb.insert(tk.END, "    " + ln[4:].strip()[:20])
                w_outline_lines.append(idx)

    def _jump_outline(_evt=None):
        sel = w_outline_lb.curselection()
        if sel and sel[0] < len(w_outline_lines):
            ln_no = w_outline_lines[sel[0]]
            w_text.mark_set(tk.INSERT, "%d.0" % ln_no)
            w_text.see("%d.0" % ln_no)
            w_text.focus_set()

    w_outline_lb.bind("<<ListboxSelect>>", _jump_outline)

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
            filetypes=[("Todos Documentos", "*.onixdoc *.onixdoc.enc *.docx *.md *.txt"), ("Word OpenXML", "*.docx"), ("Criptografado", "*.enc"), ("Todos", "*.*")],
        )
        if not fp:
            return
        jerr = check_file_jail(config, fp)
        if jerr:
            toast("Zero-Trust Jail", jerr, "error")
            return
        try:
            if fp.lower().endswith(".enc"):
                pw = simpledialog.askstring("Abrir Documento Criptografado", "Senha do cofre (HMAC-SHA256):", show="*", parent=root)
                if not pw:
                    return
                load_writer_doc(OnixWriterDoc.load_encrypted(fp, pw), fp)
            else:
                load_writer_doc(OnixWriterDoc.load(fp), fp)
        except Exception as exc:
            messagebox.showerror("Erro ao abrir", str(exc), parent=root)

    def writer_save(export_kind: str = "native"):
        writer_state["doc"].body = w_text.get("1.0", "end-1c")
        if export_kind == "docx":
            fp = filedialog.asksaveasfilename(parent=root, defaultextension=".docx", filetypes=[("Word OpenXML", "*.docx")])
        elif export_kind == "pdf":
            fp = filedialog.asksaveasfilename(parent=root, defaultextension=".pdf", filetypes=[("Adobe PDF", "*.pdf")])
        elif export_kind == "enc":
            fp = filedialog.asksaveasfilename(parent=root, defaultextension=".onixdoc.enc", filetypes=[("Documento Criptografado", "*.onixdoc.enc")])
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
            elif export_kind == "pdf":
                n = export_doc_pdf(writer_state["doc"], fp)
            elif export_kind == "enc":
                pw = simpledialog.askstring("Criptografar Documento", "Defina a senha (PBKDF2 + Encrypt-then-MAC):", show="*", parent=root)
                if not pw:
                    return
                n = writer_state["doc"].save_encrypted(fp, pw)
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
    tk.Button(w_filebar, text="Novo", command=lambda: load_writer_doc(OnixWriterDoc.from_template(tpl_var.get())), bg=p["card"], fg=p["cyan"], font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=7, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=2)
    tk.Button(w_filebar, text="Abrir (.docx/.enc)", command=writer_open, bg=p["card"], fg=p["text"], font=("Segoe UI", 8), relief=tk.FLAT, padx=7, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=2)
    tk.Button(w_filebar, text="Salvar", command=lambda: writer_save("native"), bg=p["emerald"], fg="#060A14", font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=8, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=2)
    tk.Button(w_filebar, text=".DOCX", command=lambda: writer_save("docx"), bg=p["cyan"], fg="#060A14", font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=8, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=2)
    tk.Button(w_filebar, text=".PDF", command=lambda: writer_save("pdf"), bg=p["amber"], fg="#060A14", font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=8, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=2)
    tk.Button(w_filebar, text=".HTML", command=lambda: writer_save("html"), bg=p["violet"], fg="#060A14", font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=8, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=2)
    tk.Button(w_filebar, text="Criptografar", command=lambda: writer_save("enc"), bg=p["card"], fg=p["emerald"], font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=8, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=2)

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
    # ABA 2: ONIX CALC PRO (VIEWPORT VIRTUAL 100x26 + ABAS + UNDO + PIVOT + 4 GRAFICOS)
    # =========================================================================
    tab_calc = tk.Frame(nb, bg=p["win_bg"])
    nb.add(tab_calc, text="  Onix Calc Pro (Planilhas)  ")

    VIEW_ROWS, VIEW_COLS = 18, 8
    MAX_ROWS, MAX_COLS = 100, 26
    calc_state = {
        "sheet": OnixCalcSheet.from_template("benchmark_so"),
        "active_ref": "A1",
        "row_offset": 0,
        "col_offset": 0,
        "filter_rows": None,  # None = sem filtro; list = linhas visiveis
        "cell_clip": {"mode": "", "ref": "", "value": ""},
    }

    c_bar = tk.Frame(tab_calc, bg=p["surface"])
    c_bar.pack(fill=tk.X)

    c_fxbar = tk.Frame(tab_calc, bg=p["card"])
    c_fxbar.pack(fill=tk.X)

    c_quickfx = tk.Frame(tab_calc, bg=p["surface"])
    c_quickfx.pack(fill=tk.X)
    tk.Label(c_quickfx, text="Formulas:", bg=p["surface"], fg=p["muted"], font=("Segoe UI", 7, "bold")).pack(side=tk.LEFT, padx=(8, 4), pady=2)
    for flbl, ftpl in (
        ("SOMA", "=SOMA(B2:B11)"),
        ("MEDIA", "=ARRED(MEDIA(B2:F2),1)"),
        ("SE", '=SE(G2>=9,"ELITE","ALTO")'),
        ("CONTSE", '=CONTSE(H2:H11,"ELITE")'),
        ("SOMASES", '=SOMASES(G2:G11,H2:H11,"ALTO",G2:G11,">=8.2")'),
        ("INDICE", '=INDICE(A2:G11,CORRESP("Onix OS",A2:A11),7)'),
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
    grid_wrap.pack(fill=tk.BOTH, expand=True, padx=6, pady=(4, 2))

    # Barra inferior de Abas (Multi-Sheet) + Navegacao Virtual (100x26)
    c_sheets_bar = tk.Frame(tab_calc, bg=p["surface"], height=28)
    c_sheets_bar.pack(fill=tk.X, side=tk.BOTTOM)
    c_sheets_tabs = tk.Frame(c_sheets_bar, bg=p["surface"])
    c_sheets_tabs.pack(side=tk.LEFT, padx=6)
    c_nav_box = tk.Frame(c_sheets_bar, bg=p["surface"])
    c_nav_box.pack(side=tk.RIGHT, padx=6)
    vp_lbl = tk.Label(c_nav_box, text="L1-18 | A-H", bg=p["surface"], fg=p["muted"], font=("Consolas", 8), padx=6)
    vp_lbl.pack(side=tk.LEFT)

    col_hdr_lbls = []
    row_hdr_lbls = []
    grid_slots = {}  # (vr, vc) -> tk.Label
    slot_refs = {}   # (vr, vc) -> "A1"

    tk.Label(grid_wrap, text="#", bg=p["surface"], fg=p["muted"], width=4, font=("Consolas", 8, "bold")).grid(row=0, column=0, sticky="nsew", padx=1, pady=1)
    for vc in range(VIEW_COLS):
        hl = tk.Label(grid_wrap, text=index_to_col(vc), bg=p["title_active"], fg=p["cyan"], font=("Consolas", 9, "bold"), pady=4)
        hl.grid(row=0, column=vc + 1, sticky="nsew", padx=1, pady=1)
        grid_wrap.columnconfigure(vc + 1, weight=1)
        col_hdr_lbls.append(hl)

    def _slot_for_ref(ref: str):
        for pos, r_str in slot_refs.items():
            if r_str == ref:
                return pos
        return None

    def select_cell(ref: str):
        prev_pos = _slot_for_ref(calc_state["active_ref"])
        if prev_pos in grid_slots:
            grid_slots[prev_pos].configure(highlightbackground=p["border_inactive"], highlightthickness=1)
        calc_state["active_ref"] = ref.upper()
        active_ref_lbl.configure(text=calc_state["active_ref"])
        fx_var.set(calc_state["sheet"].cells.get(calc_state["active_ref"], ""))
        cur_pos = _slot_for_ref(calc_state["active_ref"])
        if cur_pos in grid_slots:
            grid_slots[cur_pos].configure(highlightbackground=p["cyan"], highlightthickness=2)

    def rebuild_sheet_tabs():
        for ch in c_sheets_tabs.winfo_children():
            ch.destroy()
        sh = calc_state["sheet"]
        for sname in sh.list_sheets():
            is_cur = sname == sh.active_sheet
            tk.Button(
                c_sheets_tabs,
                text=sname,
                command=lambda sn=sname: (sh.switch_sheet(sn), calc_state.__setitem__("filter_rows", None), calc_state.__setitem__("row_offset", 0), refresh_calc_grid()),
                bg=p["cyan"] if is_cur else p["card"],
                fg="#05070E" if is_cur else p["text"],
                font=("Segoe UI", 8, "bold" if is_cur else "normal"),
                relief=tk.FLAT,
                padx=9,
                pady=2,
                cursor="hand2",
            ).pack(side=tk.LEFT, padx=2, pady=3)
        tk.Button(
            c_sheets_tabs,
            text="+ Aba",
            command=lambda: (sh.add_sheet(), calc_state.__setitem__("filter_rows", None), refresh_calc_grid()),
            bg=p["card"],
            fg=p["emerald"],
            font=("Segoe UI", 8, "bold"),
            relief=tk.FLAT,
            padx=7,
            pady=2,
            cursor="hand2",
        ).pack(side=tk.LEFT, padx=4, pady=3)

    def refresh_calc_grid():
        sh = calc_state["sheet"]
        evaluated = sh.evaluate_all()
        summary_rows = set()
        for r_i in range(2, MAX_ROWS + 1):
            a_txt = str(evaluated.get("A%d" % r_i, "")).strip().upper()
            if a_txt in ("TOTAL", "MEDIA", "MEDIA GERAL", "MEDIANA", "MAXIMO", "MINIMO"):
                summary_rows.add(r_i)

        c_off = calc_state["col_offset"]
        r_off = calc_state["row_offset"]
        filt = calc_state["filter_rows"]
        if filt is not None:
            vis_rows = [1] + filt
            row_list = [vis_rows[r_off + i] if (r_off + i) < len(vis_rows) else (MAX_ROWS + 1) for i in range(VIEW_ROWS)]
        else:
            row_list = [1 + r_off + i for i in range(VIEW_ROWS)]

        for vc in range(VIEW_COLS):
            col_hdr_lbls[vc].configure(text=index_to_col(c_off + vc))

        slot_refs.clear()
        for vr in range(VIEW_ROWS):
            r_num = row_list[vr]
            if r_num > MAX_ROWS:
                row_hdr_lbls[vr].configure(text="")
                for vc in range(VIEW_COLS):
                    grid_slots[(vr, vc)].configure(text="", bg="#060A14", highlightbackground=p["border_inactive"], highlightthickness=1)
                continue
            row_hdr_lbls[vr].configure(text=str(r_num))
            for vc in range(VIEW_COLS):
                ref = "%s%d" % (index_to_col(c_off + vc), r_num)
                slot_refs[(vr, vc)] = ref
                lbl = grid_slots[(vr, vc)]
                raw = sh.cells.get(ref, "")
                val = evaluated.get(ref, "")
                txt = sh.format_display(ref, val)
                up = txt.strip().upper()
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
                lbl.configure(
                    text=txt,
                    fg=fg,
                    bg=bg,
                    font=("Consolas", 9, "bold" if r_num == 1 else "normal"),
                    highlightbackground=p["border_inactive"],
                    highlightthickness=1,
                )
        vp_lbl.configure(
            text="L%d-%d | %s-%s%s"
            % (
                1 + r_off,
                min(MAX_ROWS, r_off + VIEW_ROWS),
                index_to_col(c_off),
                index_to_col(c_off + VIEW_COLS - 1),
                " [FILTRO]" if filt is not None else "",
            )
        )
        rebuild_sheet_tabs()
        select_cell(calc_state["active_ref"])

    def scroll_calc(dr: int = 0, dc: int = 0):
        calc_state["row_offset"] = max(0, min(MAX_ROWS - VIEW_ROWS, calc_state["row_offset"] + dr))
        calc_state["col_offset"] = max(0, min(MAX_COLS - VIEW_COLS, calc_state["col_offset"] + dc))
        refresh_calc_grid()

    for nlbl, dr, dc in (("<<", 0, -4), ("<", 0, -1), ("^", -5, 0), ("v", 5, 0), (">", 0, 1), (">>", 0, 4)):
        tk.Button(c_nav_box, text=nlbl, command=lambda r_d=dr, c_d=dc: scroll_calc(r_d, c_d), bg=p["card"], fg=p["cyan"], font=("Consolas", 8, "bold"), relief=tk.FLAT, padx=5, pady=1, cursor="hand2").pack(side=tk.LEFT, padx=1)

    def commit_formula(_evt=None):
        ref = calc_state["active_ref"]
        calc_state["sheet"].set_cell(ref, fx_var.get().strip(), record_undo=True)
        refresh_calc_grid()
        status("Calc: %s atualizado" % ref)

    def move_selection(dr: int, dc: int):
        ref = calc_state["active_ref"]
        c_str = "".join(c for c in ref if c.isalpha()) or "A"
        r_num = int("".join(c for c in ref if c.isdigit()) or "1")
        nc = max(0, min(MAX_COLS - 1, col_to_index(c_str) + dc))
        nr = max(1, min(MAX_ROWS, r_num + dr))
        if nr - 1 < calc_state["row_offset"]:
            calc_state["row_offset"] = nr - 1
        elif nr - 1 >= calc_state["row_offset"] + VIEW_ROWS:
            calc_state["row_offset"] = nr - VIEW_ROWS
        if nc < calc_state["col_offset"]:
            calc_state["col_offset"] = nc
        elif nc >= calc_state["col_offset"] + VIEW_COLS:
            calc_state["col_offset"] = nc - VIEW_COLS + 1
        calc_state["active_ref"] = "%s%d" % (index_to_col(nc), nr)
        refresh_calc_grid()

    def start_inline_edit(vr: int, vc: int):
        ref = slot_refs.get((vr, vc))
        if not ref:
            return
        select_cell(ref)
        lbl = grid_slots[(vr, vc)]
        ed = tk.Entry(grid_wrap, bg="#040812", fg=p["cyan"], insertbackground=p["cyan"], font=("Consolas", 9), relief=tk.FLAT, highlightthickness=2, highlightbackground=p["emerald"])
        ed.insert(0, calc_state["sheet"].cells.get(ref, ""))
        ed.grid(row=vr + 1, column=vc + 1, sticky="nsew", padx=1, pady=1)
        ed.focus_set()
        ed.select_range(0, tk.END)

        def _commit(_e=None):
            val = ed.get().strip()
            ed.destroy()
            calc_state["sheet"].set_cell(ref, val, record_undo=True)
            refresh_calc_grid()

        ed.bind("<Return>", lambda _e: (_commit(), move_selection(1, 0)))
        ed.bind("<Tab>", lambda _e: (_commit(), move_selection(0, 1), "break")[2])
        ed.bind("<Escape>", lambda _e: ed.destroy())
        ed.bind("<FocusOut>", _commit)

    fx_entry.bind("<Return>", lambda _e: (commit_formula(), move_selection(1, 0)))
    fx_entry.bind("<Tab>", lambda _e: (commit_formula(), move_selection(0, 1), "break")[2])

    for vr in range(VIEW_ROWS):
        rl = tk.Label(grid_wrap, text=str(vr + 1), bg=p["title_active"], fg=p["muted"], font=("Consolas", 8, "bold"), width=4)
        rl.grid(row=vr + 1, column=0, sticky="nsew", padx=1, pady=1)
        grid_wrap.rowconfigure(vr + 1, weight=1)
        row_hdr_lbls.append(rl)
        for vc in range(VIEW_COLS):
            cell_lbl = tk.Label(
                grid_wrap,
                text="",
                bg="#080E1B",
                fg=p["text"],
                font=("Consolas", 9),
                anchor="w",
                padx=6,
                highlightthickness=1,
                highlightbackground=p["border_inactive"],
                cursor="hand2",
            )
            cell_lbl.grid(row=vr + 1, column=vc + 1, sticky="nsew", padx=1, pady=1)
            cell_lbl.bind("<Button-1>", lambda _e, r=vr, c=vc: (select_cell(slot_refs.get((r, c), "A1")), fx_entry.focus_set()))
            cell_lbl.bind("<Double-Button-1>", lambda _e, r=vr, c=vc: start_inline_edit(r, c))
            grid_slots[(vr, vc)] = cell_lbl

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

    def calc_undo():
        if calc_state["sheet"].undo():
            refresh_calc_grid()
            status("Calc: desfazer aplicado")

    def calc_redo():
        if calc_state["sheet"].redo():
            refresh_calc_grid()
            status("Calc: refazer aplicado")

    def calc_filter():
        if calc_state["filter_rows"] is not None:
            calc_state["filter_rows"] = None
            calc_state["row_offset"] = 0
            refresh_calc_grid()
            status("Calc: filtro removido")
            return
        ref = calc_state["active_ref"]
        col_ch = "".join(c for c in ref if c.isalpha()) or "H"
        crit = simpledialog.askstring("AutoFiltro (Coluna %s)" % col_ch, "Criterio (ex: ELITE, >=8.5, *Linux*):", parent=root)
        if not crit:
            return
        matched = calc_state["sheet"].filter_rows(col_ch, crit.strip())
        calc_state["filter_rows"] = matched
        calc_state["row_offset"] = 0
        refresh_calc_grid()
        status("Calc: %d linha(s) filtradas em %s (%s)" % (len(matched), col_ch, crit))

    def calc_pivot_modal():
        gc = simpledialog.askstring("Tabela Dinamica (Pivot)", "Coluna de agrupamento (ex: H):", initialvalue="H", parent=root)
        if not gc:
            return
        vc = simpledialog.askstring("Tabela Dinamica (Pivot)", "Coluna numerica de valores (ex: G):", initialvalue="G", parent=root)
        if not vc:
            return
        rows = calc_state["sheet"].pivot_summary(group_col=gc.strip(), value_col=vc.strip())
        if not rows:
            messagebox.showinfo("Pivot", "Nenhum dado agrupavel encontrado.", parent=root)
            return
        pw = tk.Toplevel(root)
        pw.title("Onix Calc - Tabela Dinamica (%s por %s)" % (vc.upper(), gc.upper()))
        pw.geometry("580x320")
        pw.configure(bg=p["win_bg"])
        txt = tk.Text(pw, bg="#050912", fg=p["text"], font=("Consolas", 10), relief=tk.FLAT, padx=14, pady=12)
        txt.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        lines = ["=== TABELA DINAMICA (%s por %s) ===" % (vc.upper(), gc.upper()), ""]
        lines.append("%-16s | %-5s | %-9s | %-8s | %-6s | %-6s" % ("Grupo", "Cont", "Soma", "Media", "Min", "Max"))
        lines.append("-" * 64)
        for r in rows:
            lines.append("%-16s | %-5d | %-9.2f | %-8.2f | %-6.2f | %-6.2f" % (r["group"][:16], r["count"], r["sum"], r["avg"], r["min"], r["max"]))
        txt.insert("1.0", "\n".join(lines))
        txt.configure(state=tk.DISABLED)

    def calc_format_cell(fmt_name: str):
        calc_state["sheet"].set_format(calc_state["active_ref"], fmt_name)
        refresh_calc_grid()

    def calc_show_chart():
        evaluated = calc_state["sheet"].evaluate_all()
        val_col = "G" if isinstance(evaluated.get("G2", ""), (int, float)) else "B"
        val_title = str(evaluated.get("%s1" % val_col, val_col))
        pairs = []
        for r_idx in range(2, MAX_ROWS + 1):
            label = str(evaluated.get("A%d" % r_idx, "")).strip()
            if not label or label.upper() in ("TOTAL", "MEDIA", "MEDIA GERAL", "MEDIANA", "MAXIMO", "MINIMO"):
                continue
            val = evaluated.get("%s%d" % (val_col, r_idx), "")
            if isinstance(val, (int, float)):
                pairs.append((label[:16], float(val)))
        if not pairs:
            messagebox.showinfo("Grafico Onix Calc", "Preencha rotulos na coluna A e valores numericos na coluna B ou G.", parent=root)
            return
        chart_win = tk.Toplevel(root)
        chart_win.title("Onix Calc Pro - Graficos (%s)" % calc_state["sheet"].title)
        chart_win.geometry("760x460")
        chart_win.configure(bg=p["win_bg"])
        chart_modes = ("bar_h", "col", "line", "pie")
        mode_labels = {"bar_h": "Barras", "col": "Colunas", "line": "Linha", "pie": "Pizza"}
        mode_state = {"idx": 0 if len(pairs) > 6 else 1}

        top_c = tk.Frame(chart_win, bg=p["surface"], padx=10, pady=6)
        top_c.pack(fill=tk.X)
        title_lbl_c = tk.Label(top_c, text="%s (%s)" % (calc_state["sheet"].title, val_title), bg=p["surface"], fg=p["cyan"], font=("Segoe UI", 9, "bold"))
        title_lbl_c.pack(side=tk.LEFT)

        cv = tk.Canvas(chart_win, bg="#050912", highlightthickness=0)
        cv.pack(fill=tk.BOTH, expand=True, padx=14, pady=12)

        def draw_chart(_evt=None):
            cv.delete("all")
            w = max(560, cv.winfo_width() or 700)
            h = max(300, cv.winfo_height() or 370)
            max_v = max(abs(v) for _, v in pairs) or 1.0
            colors = (p["cyan"], p["emerald"], p["violet"], p["amber"], p["crimson"])
            cmode = chart_modes[mode_state["idx"]]
            title_lbl_c.configure(text="%s (%s)  |  Tipo: %s" % (calc_state["sheet"].title, val_title, mode_labels[cmode]))
            if cmode == "bar_h":
                row_h = max(20, int((h - 40) / max(1, len(pairs))))
                for i, (lbl, val) in enumerate(pairs):
                    y0 = 20 + i * row_h
                    bar_len = int((abs(val) / max_v) * (w - 220))
                    col = p["emerald"] if lbl.lower().startswith("onix") else colors[i % len(colors)]
                    cv.create_text(132, y0 + row_h // 2, text=lbl, fill=p["text"], font=("Segoe UI", 8, "bold"), anchor="e")
                    cv.create_rectangle(142, y0 + 3, 142 + max(4, bar_len), y0 + row_h - 5, fill=col, outline="")
                    cv.create_text(150 + bar_len, y0 + row_h // 2, text="%.1f" % val, fill=p["cyan"], font=("Consolas", 8, "bold"), anchor="w")
            elif cmode == "col":
                bar_w = max(28, int((w - 90) / max(1, len(pairs))) - 14)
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
            elif cmode == "line":
                base_y = h - 48
                step_x = (w - 100) / max(1, len(pairs) - 1) if len(pairs) > 1 else 0
                pts = []
                for i, (lbl, val) in enumerate(pairs):
                    px = int(50 + i * step_x)
                    py = int(base_y - (abs(val) / max_v) * (base_y - 44))
                    pts.append((px, py, lbl, val))
                cv.create_line(34, base_y, w - 24, base_y, fill=p["muted"], width=1)
                for i in range(len(pts) - 1):
                    cv.create_line(pts[i][0], pts[i][1], pts[i + 1][0], pts[i + 1][1], fill=p["cyan"], width=2)
                for px, py, lbl, val in pts:
                    cv.create_oval(px - 4, py - 4, px + 4, py + 4, fill=p["emerald"], outline=p["text"])
                    cv.create_text(px, py - 12, text="%.1f" % val, fill=p["text"], font=("Consolas", 8, "bold"))
                    cv.create_text(px, base_y + 14, text=lbl[:9], fill=p["muted"], font=("Segoe UI", 7))
            else:
                total = sum(abs(v) for _, v in pairs) or 1.0
                rad = min(w // 3, h // 2 - 28)
                cx, cy = int(w * 0.34), h // 2
                start_ang = 0.0
                for i, (lbl, val) in enumerate(pairs):
                    ext = (abs(val) / total) * 360.0
                    col = colors[i % len(colors)]
                    cv.create_arc(cx - rad, cy - rad, cx + rad, cy + rad, start=start_ang, extent=ext, fill=col, outline="#050912", width=2)
                    ly = 24 + i * 22
                    cv.create_rectangle(int(w * 0.66), ly, int(w * 0.66) + 12, ly + 12, fill=col, outline="")
                    cv.create_text(int(w * 0.66) + 18, ly + 6, text="%s (%.1f%%)" % (lbl[:14], (abs(val) / total) * 100.0), fill=p["text"], font=("Consolas", 8), anchor="w")
                    start_ang += ext

        for idx_m, mkey in enumerate(chart_modes):
            tk.Button(top_c, text=mode_labels[mkey], command=lambda mi=idx_m: (mode_state.__setitem__("idx", mi), draw_chart()), bg=p["card"], fg=p["text"], font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=8, pady=2, cursor="hand2").pack(side=tk.RIGHT, padx=2)
        cv.bind("<Configure>", draw_chart)
        chart_win.after(40, draw_chart)

    def calc_open():
        fp = filedialog.askopenfilename(parent=root, title="Abrir Planilha", filetypes=[("Todas Planilhas", "*.onixsheet *.onixsheet.enc *.xlsx *.csv"), ("Excel OpenXML", "*.xlsx"), ("Criptografada", "*.enc"), ("Todos", "*.*")])
        if not fp:
            return
        jerr = check_file_jail(config, fp)
        if jerr:
            toast("Zero-Trust Jail", jerr, "error")
            return
        try:
            if fp.lower().endswith(".enc"):
                pw = simpledialog.askstring("Abrir Planilha Criptografada", "Senha do cofre:", show="*", parent=root)
                if not pw:
                    return
                calc_state["sheet"] = OnixCalcSheet.load_encrypted(fp, pw)
            else:
                calc_state["sheet"] = OnixCalcSheet.load(fp)
            calc_state["row_offset"] = 0
            calc_state["col_offset"] = 0
            calc_state["filter_rows"] = None
            refresh_calc_grid()
            status("Planilha aberta: %s" % os.path.basename(fp))
        except Exception as exc:
            messagebox.showerror("Erro ao abrir", str(exc), parent=root)

    def calc_save(kind: str = "native"):
        if kind == "xlsx":
            fp = filedialog.asksaveasfilename(parent=root, defaultextension=".xlsx", filetypes=[("Excel OpenXML", "*.xlsx")])
        elif kind == "pdf":
            fp = filedialog.asksaveasfilename(parent=root, defaultextension=".pdf", filetypes=[("Adobe PDF", "*.pdf")])
        elif kind == "enc":
            fp = filedialog.asksaveasfilename(parent=root, defaultextension=".onixsheet.enc", filetypes=[("Planilha Criptografada", "*.onixsheet.enc")])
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
            elif kind == "pdf":
                n = export_sheet_pdf(calc_state["sheet"], fp)
            elif kind == "enc":
                pw = simpledialog.askstring("Criptografar Planilha", "Defina a senha (PBKDF2 + Encrypt-then-MAC):", show="*", parent=root)
                if not pw:
                    return
                n = calc_state["sheet"].save_encrypted(fp, pw)
            elif kind == "csv":
                n = atomic_write_bytes(fp, calc_state["sheet"].to_csv_bytes())
            else:
                n = atomic_write_bytes(fp, calc_state["sheet"].to_json_bytes())
            toast("Onix Calc", "Salvo (%d bytes): %s" % (n, os.path.basename(fp)), "ok")
        except Exception as exc:
            messagebox.showerror("Erro ao salvar", str(exc), parent=root)

    stpl_var = tk.StringVar(value="benchmark_so")
    tk.Label(c_bar, text="Modelo:", bg=p["surface"], fg=p["muted"], font=("Segoe UI", 8)).pack(side=tk.LEFT, padx=(6, 3), pady=5)
    ttk.Combobox(c_bar, textvariable=stpl_var, values=sorted(SHEET_TEMPLATES), state="readonly", width=11).pack(side=tk.LEFT, pady=5)
    tk.Button(c_bar, text="Nova", command=lambda: (calc_state.__setitem__("sheet", OnixCalcSheet.from_template(stpl_var.get())), calc_state.__setitem__("filter_rows", None), refresh_calc_grid()), bg=p["card"], fg=p["cyan"], font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=6, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=1)
    tk.Button(c_bar, text="Abrir", command=calc_open, bg=p["card"], fg=p["text"], font=("Segoe UI", 8), relief=tk.FLAT, padx=6, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=1)
    tk.Button(c_bar, text="Salvar", command=lambda: calc_save("native"), bg=p["emerald"], fg="#060A14", font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=6, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=1)
    tk.Button(c_bar, text=".XLSX", command=lambda: calc_save("xlsx"), bg=p["cyan"], fg="#060A14", font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=6, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=1)
    tk.Button(c_bar, text=".PDF", command=lambda: calc_save("pdf"), bg=p["amber"], fg="#060A14", font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=6, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=1)
    tk.Button(c_bar, text="Cript.", command=lambda: calc_save("enc"), bg=p["card"], fg=p["emerald"], font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=6, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=1)
    tk.Button(c_bar, text="AutoSoma", command=calc_autosum, bg=p["card"], fg=p["emerald"], font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=6, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=1)
    tk.Button(c_bar, text="A-Z", command=lambda: calc_sort(False), bg=p["card"], fg=p["text"], font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=5, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=1)
    tk.Button(c_bar, text="Z-A", command=lambda: calc_sort(True), bg=p["card"], fg=p["text"], font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=5, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=1)
    tk.Button(c_bar, text="Filtro", command=calc_filter, bg=p["card"], fg=p["cyan"], font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=6, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=1)
    tk.Button(c_bar, text="Pivot", command=calc_pivot_modal, bg=p["card"], fg=p["violet"], font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=6, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=1)
    tk.Button(c_bar, text="R$", command=lambda: calc_format_cell("currency"), bg=p["card"], fg=p["amber"], font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=5, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=1)
    tk.Button(c_bar, text="%", command=lambda: calc_format_cell("percent"), bg=p["card"], fg=p["amber"], font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=5, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=1)
    tk.Button(c_bar, text="Grafico", command=calc_show_chart, bg=p["violet"], fg="#060A14", font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=7, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=2)

    for cl, cf in (("Refazer", calc_redo), ("Desfazer", calc_undo), ("Colar", calc_paste_cell), ("Recortar", calc_cut_cell), ("Copiar", calc_copy_cell)):
        tk.Button(c_fxbar, text=cl, command=cf, bg=p["surface"], fg=p["text"], font=("Segoe UI", 8), relief=tk.FLAT, padx=6, pady=2, cursor="hand2").pack(side=tk.RIGHT, padx=1, pady=4)
    tk.Button(c_fxbar, text="Aplicar", command=commit_formula, bg=p["emerald"], fg="#060A14", font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=8, pady=2, cursor="hand2").pack(side=tk.RIGHT, padx=2, pady=4)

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
    cb_lay = ttk.Combobox(row_lt, textvariable=slay_var, values=("cover", "bullets", "two_col", "kpi"), state="readonly", width=9)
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
        elif sl.get("layout") == "kpi":
            cv.create_text(36, 42, text=sl.get("title", ""), fill=th["accent"], font=("Segoe UI", 16, "bold"), anchor="nw")
            cv.create_text(w // 2, int(h * 0.45), text=sl.get("subtitle", "100%"), fill=th["fg"], font=("Segoe UI", 34, "bold"), justify=tk.CENTER)
            y_cur = int(h * 0.66)
            for b in sl.get("bullets", [])[:3]:
                cv.create_text(w // 2, y_cur, text=str(b), fill=th["muted"], font=("Segoe UI", 10))
                y_cur += 24
        elif sl.get("layout") == "two_col":
            cv.create_text(36, 42, text=sl.get("title", ""), fill=th["accent"], font=("Segoe UI", 16, "bold"), anchor="nw")
            cv.create_text(36, 76, text=sl.get("subtitle", ""), fill=th["muted"], font=("Segoe UI", 10), anchor="nw")
            bl = [str(b) for b in sl.get("bullets", []) if str(b).strip()]
            mid = max(1, (len(bl) + 1) // 2)
            y1, y2 = 120, 120
            for b in bl[:mid]:
                cv.create_text(40, y1, text="*  " + b, fill=th["fg"], font=("Segoe UI", 10), anchor="nw", width=(w // 2) - 56)
                y1 += 34
            for b in bl[mid:]:
                cv.create_text(w // 2 + 12, y2, text="*  " + b, fill=th["fg"], font=("Segoe UI", 10), anchor="nw", width=(w // 2) - 56)
                y2 += 34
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

    def slide_open():
        fp = filedialog.askopenfilename(parent=root, title="Abrir Apresentacao", filetypes=[("Apresentacoes Onix/PPTX", "*.onixdeck *.pptx"), ("PowerPoint", "*.pptx"), ("Todos", "*.*")])
        if not fp:
            return
        jerr = check_file_jail(config, fp)
        if jerr:
            toast("Zero-Trust Jail", jerr, "error")
            return
        try:
            deck_state["deck"] = OnixSlidesDeck.load(fp)
            deck_state["idx"] = 0
            sync_slide_list()
            status("Apresentacao aberta: %s" % os.path.basename(fp))
        except Exception as exc:
            messagebox.showerror("Erro ao abrir", str(exc), parent=root)

    def slide_save(kind: str = "native"):
        apply_slide_edits()
        if kind == "pptx":
            fp = filedialog.asksaveasfilename(parent=root, defaultextension=".pptx", filetypes=[("PowerPoint OpenXML", "*.pptx")])
        elif kind == "pdf":
            fp = filedialog.asksaveasfilename(parent=root, defaultextension=".pdf", filetypes=[("Adobe PDF", "*.pdf")])
        elif kind == "html":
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
            if kind == "pptx":
                n = export_pptx(deck_state["deck"], fp)
            elif kind == "pdf":
                n = export_deck_pdf(deck_state["deck"], fp)
            elif kind == "html":
                n = atomic_write_bytes(fp, deck_state["deck"].to_html_slideshow().encode("utf-8"))
            else:
                n = atomic_write_bytes(fp, deck_state["deck"].to_json_bytes())
            toast("Onix Slides", "Salvo (%d bytes): %s" % (n, os.path.basename(fp)), "ok")
        except Exception as exc:
            messagebox.showerror("Erro ao salvar", str(exc), parent=root)

    dtpl_var = tk.StringVar(value="pitch")
    tk.Label(s_bar, text="Modelo:", bg=p["surface"], fg=p["muted"], font=("Segoe UI", 8)).pack(side=tk.LEFT, padx=(6, 3), pady=5)
    ttk.Combobox(s_bar, textvariable=dtpl_var, values=sorted(DECK_TEMPLATES), state="readonly", width=8).pack(side=tk.LEFT, pady=5)
    tk.Button(s_bar, text="Novo", command=lambda: (deck_state.__setitem__("deck", OnixSlidesDeck.from_template(dtpl_var.get())), deck_state.__setitem__("idx", 0), sync_slide_list()), bg=p["card"], fg=p["cyan"], font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=6, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=2)
    tk.Button(s_bar, text="Abrir", command=slide_open, bg=p["card"], fg=p["text"], font=("Segoe UI", 8), relief=tk.FLAT, padx=6, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=1)
    tk.Button(s_bar, text="+ Slide", command=slide_add, bg=p["card"], fg=p["text"], font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=6, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=1)
    tk.Button(s_bar, text="Dup", command=slide_dup, bg=p["card"], fg=p["text"], font=("Segoe UI", 8), relief=tk.FLAT, padx=6, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=1)
    tk.Button(s_bar, text="Subir", command=lambda: slide_move(-1), bg=p["card"], fg=p["text"], font=("Segoe UI", 8), relief=tk.FLAT, padx=5, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=1)
    tk.Button(s_bar, text="Descer", command=lambda: slide_move(1), bg=p["card"], fg=p["text"], font=("Segoe UI", 8), relief=tk.FLAT, padx=5, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=1)
    tk.Button(s_bar, text="Excluir", command=slide_del, bg=p["card"], fg=p["crimson"], font=("Segoe UI", 8), relief=tk.FLAT, padx=6, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=1)
    tk.Button(s_bar, text="Salvar", command=lambda: slide_save("native"), bg=p["emerald"], fg="#060A14", font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=7, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=2)
    tk.Button(s_bar, text=".PPTX", command=lambda: slide_save("pptx"), bg=p["cyan"], fg="#060A14", font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=7, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=1)
    tk.Button(s_bar, text=".PDF", command=lambda: slide_save("pdf"), bg=p["amber"], fg="#060A14", font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=7, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=1)
    tk.Button(s_bar, text=".HTML", command=lambda: slide_save("html"), bg=p["violet"], fg="#060A14", font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=7, pady=3, cursor="hand2").pack(side=tk.LEFT, padx=1)
    tk.Button(s_bar, text="Apresentar (F5)", command=slide_present, bg=p["cyan"], fg="#060A14", font=("Segoe UI", 8, "bold"), relief=tk.FLAT, padx=9, pady=3, cursor="hand2").pack(side=tk.RIGHT, padx=6, pady=5)

    sync_slide_list()

    def open_office_ai_helper(_evt=None):
        from onixos.office.ai_assistant import deck_from_sheet, nl_to_calc_formula, summarize_writer_doc

        cur_tab = nb.index(nb.select())
        if cur_tab == 0:
            writer_state["doc"].body = w_text.get("1.0", "end-1c")
            summary = summarize_writer_doc(writer_state["doc"])
            if messagebox.askyesno("Onix Office IA (Writer)", summary + "\n\nInserir este resumo no topo do documento?", parent=root):
                w_text.insert("1.0", summary + "\n\n")
                apply_markdown_visual_tags()
                sync_writer_stats()
                toast("IA Writer", "Resumo executivo inserido com sucesso.", "ok")
        elif cur_tab == 1:
            q = simpledialog.askstring(
                "Onix Office IA (Calc Zero-Trust)",
                "Descreva a formula em portugues (ex.: 'media coluna G', 'contar ELITE na coluna H', 'explicar #DIV/0!'):",
                parent=root,
            )
            if not q:
                return
            res = nl_to_calc_formula(q)
            if res["formula"]:
                ref = calc_state["selected"]
                calc_state["sheet"].set_cell(ref, res["formula"], record_undo=True)
                formula_var.set(res["formula"])
                refresh_calc_grid()
                toast("IA Calc", "Inserido em %s: %s (%s)" % (ref, res["formula"], res["explanation"]), "ok")
            else:
                messagebox.showinfo("Onix Office IA (Diagnostico)", res["explanation"], parent=root)
        else:
            if messagebox.askyesno("Onix Office IA (Slides)", "Gerar nova apresentacao executiva automaticamente a partir da planilha ativa do Onix Calc?", parent=root):
                deck_state["deck"] = deck_from_sheet(calc_state["sheet"])
                deck_state["idx"] = 0
                sync_slide_list()
                toast("IA Slides", "Apresentacao gerada a partir da planilha ativa!", "ok")

    ai_btn.configure(command=open_office_ai_helper)
    root.bind("<Control-j>", open_office_ai_helper)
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
