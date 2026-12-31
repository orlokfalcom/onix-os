"""OfficeAgent - automacao Zero-Trust do Onix Office Suite via CLI / IA.

Verbos fechados:
    status            lista recursos e formatos suportados pelo Onix Office Suite
    new_doc           cria documento (.onixdoc/.md) a partir de template (s/N)
    export_docx       exporta documento para .docx OpenXML compativel com Word (s/N)
    calc_eval         avalia formula ou planilha (.onixsheet/.csv) sem modificar disco
    export_xlsx       exporta planilha para .xlsx OpenXML compativel com Excel (s/N)
    new_deck          cria apresentacao (.onixdeck) a partir de template (s/N)
    export_deck_html  exporta apresentacao .onixdeck para slideshow HTML interativo (s/N)
    doc_stats         calcula palavras, caracteres, tempo de leitura e SHA-256
"""

import os

from onixos import __version__
from onixos.agents.base_agent import BaseAgent
from onixos.office.engine import (
    DECK_TEMPLATES,
    DOC_TEMPLATES,
    SHEET_TEMPLATES,
    FormulaEngine,
    OnixCalcSheet,
    OnixSlidesDeck,
    OnixWriterDoc,
    atomic_write_bytes,
    export_deck_pdf,
    export_doc_pdf,
    export_docx,
    export_pptx,
    export_sheet_pdf,
    export_typst,
    export_xlsx,
)
from onixos.security.permissions import check_file_jail


_INSTALL_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _resolve(path) -> str:
    return os.path.abspath(os.path.expanduser(str(path or ".")))


def _resolve_existing(path) -> str:
    raw = str(path or "").strip()
    cand = _resolve(raw)
    if os.path.isfile(cand):
        return cand
    if raw and not os.path.isabs(raw):
        alt = os.path.abspath(os.path.join(_INSTALL_ROOT, raw))
        if os.path.isfile(alt):
            return alt
    return cand


class OfficeAgent(BaseAgent):
    name = "office"
    description = "Onix Office Suite (Writer DOCX, Calc XLSX/Formulas, Slides HTML)"
    capabilities = {
        "status",
        "new_doc",
        "export_docx",
        "calc_eval",
        "calc_pivot",
        "export_xlsx",
        "new_deck",
        "export_deck_html",
        "export_pptx",
        "export_pdf",
        "export_typst",
        "doc_stats",
        "ai_formula",
        "calc_chart_svg",
        "deck_from_report",
        "sovereign_guard",
    }

    def do_status(self) -> str:
        ver = getattr(self.config, "version", __version__) if self.config else __version__
        return "\n".join([
            "=== Onix Office Suite v%s (100%% Python stdlib, Zero-Trust) ===" % ver,
            "  Onix Writer : .onixdoc, .onixdoc.enc, .docx (leitura+escrita), .pdf, .typ (Typst), .md, .html",
            "                Modelos: %s" % ", ".join(sorted(DOC_TEMPLATES)),
            "  Onix Calc   : .onixsheet, .onixsheet.enc, .xlsx (leitura+escrita), .pdf, .csv + Multi-Abas + Pivot + Graficos",
            "                Formulas: SOMA, SOMASE, SOMASES, MEDIA, MEDIANA, DESVPAD, CONT, CONTSE, CONTSES, SE, SEERRO,",
            "                          SECONJUNTO, PROCV, PROCX, INDICE, CORRESP, UNICO, DIAS, TEXTO, E/OU/NAO, MULT, ARRED",
            "                Modelos: %s" % ", ".join(sorted(SHEET_TEMPLATES)),
            "  Onix Slides : .onixdeck, .pptx (leitura+escrita), .pdf, slideshow .html + Tela Cheia (F5)",
            "                Modelos: %s" % ", ".join(sorted(DECK_TEMPLATES)),
            "  Interface   : Onix Desktop (icone OFF) ou 'python main.py --office'",
        ])

    def do_new_doc(self, path, template="relatorio", title="") -> str:
        target = _resolve(path)
        jail_err = check_file_jail(self.config, target)
        if jail_err:
            return jail_err
        doc = OnixWriterDoc.from_template(template, title=title)
        data = doc.to_json_bytes() if target.lower().endswith(".onixdoc") else doc.body.encode("utf-8")
        n = atomic_write_bytes(target, data)
        return "Documento criado (%s): %s (%d bytes, SHA-256: %s)" % (template, target, n, doc.sha256()[:12])

    def do_export_docx(self, src, dst="") -> str:
        src_t = _resolve_existing(src)
        dst_t = _resolve(dst) if dst else (os.path.splitext(src_t)[0] + ".docx")
        for p in (src_t, dst_t):
            jerr = check_file_jail(self.config, p)
            if jerr:
                return jerr
        if not os.path.isfile(src_t):
            return "[ERRO] documento origem nao encontrado: %s" % src_t
        doc = OnixWriterDoc.load(src_t)
        n = export_docx(doc, dst_t)
        return "DOCX exportado com sucesso: %s (%d bytes)" % (dst_t, n)

    def do_export_typst(self, src, dst="") -> str:
        src_t = _resolve_existing(src)
        dst_t = _resolve(dst) if dst else (os.path.splitext(src_t)[0] + ".typ")
        for p in (src_t, dst_t):
            jerr = check_file_jail(self.config, p)
            if jerr:
                return jerr
        if not os.path.isfile(src_t):
            return "[ERRO] documento origem nao encontrado: %s" % src_t
        doc = OnixWriterDoc.load(src_t)
        res = export_typst(doc, dst_t)
        return "Typst (.typ) exportado com sucesso: %s (%d bytes)" % (res["path"], int(res["size_bytes"]))

    def do_doc_stats(self, path) -> str:
        target = _resolve_existing(path)
        jerr = check_file_jail(self.config, target)
        if jerr:
            return jerr
        if not os.path.isfile(target):
            return "[ERRO] documento nao encontrado: %s" % target
        st = OnixWriterDoc.load(target).stats()
        return "\n".join([
            "Estatisticas do documento (%s):" % target,
            "  Titulo     : %s" % st["title"],
            "  Palavras   : %d | Caracteres: %d (%d sem espacos)" % (st["words"], st["chars"], st["chars_no_space"]),
            "  Paragrafos : %d | Linhas: %d | Leitura estimada: ~%d min" % (st["paragraphs"], st["lines"], st["reading_minutes"]),
            "  SHA-256    : %s" % st["sha256"],
        ])

    def do_calc_eval(self, expr="", path="") -> str:
        if path:
            target = _resolve_existing(path)
            jerr = check_file_jail(self.config, target)
            if jerr:
                return jerr
            if not os.path.isfile(target):
                return "[ERRO] planilha nao encontrada: %s" % target
            sheet = OnixCalcSheet.load(target)
            vals = sheet.evaluate_all()
            from onixos.office.engine import CELL_REF_RE, col_to_index, index_to_col

            max_r, max_c = 1, 1
            for ref in sheet.cells:
                m = CELL_REF_RE.fullmatch(ref)
                if m:
                    max_c = max(max_c, col_to_index(m.group(1)) + 1)
                    max_r = max(max_r, int(m.group(2)))
            lines = ["Planilha avaliada: %s (%d celula(s))" % (sheet.title, len(vals))]
            for r in range(1, min(max_r, 30) + 1):
                row_items = [str(vals.get("%s%d" % (index_to_col(c), r), "")) for c in range(max_c)]
                if any(x != "" for x in row_items):
                    lines.append("  L%-2d | %s" % (r, " | ".join("%-14s" % x[:14] for x in row_items)))
            return "\n".join(lines)
        if not expr:
            return "[ERRO] informe uma formula (ex.: office calc '=SOMA(10,20,30)') ou arquivo."
        res = FormulaEngine({}).evaluate_formula(str(expr))
        return "Resultado (%s): %s" % (expr, res)

    def do_export_xlsx(self, src="", dst="planilha.xlsx", template="orcamento") -> str:
        dst_t = _resolve(dst)
        jerr = check_file_jail(self.config, dst_t)
        if jerr:
            return jerr
        if src:
            src_t = _resolve_existing(src)
            jerr2 = check_file_jail(self.config, src_t)
            if jerr2:
                return jerr2
            if not os.path.isfile(src_t):
                return "[ERRO] planilha origem nao encontrada: %s" % src_t
            sheet = OnixCalcSheet.load(src_t)
        else:
            sheet = OnixCalcSheet.from_template(template)
        n = export_xlsx(sheet, dst_t)
        return "XLSX exportado com sucesso: %s (%d bytes)" % (dst_t, n)

    def do_new_deck(self, path, template="pitch", title="") -> str:
        target = _resolve(path)
        jerr = check_file_jail(self.config, target)
        if jerr:
            return jerr
        deck = OnixSlidesDeck.from_template(template, title=title)
        n = atomic_write_bytes(target, deck.to_json_bytes())
        return "Apresentacao criada (%s, %d slides): %s (%d bytes)" % (template, len(deck.slides), target, n)

    def do_export_deck_html(self, src, dst="") -> str:
        src_t = _resolve_existing(src)
        dst_t = _resolve(dst) if dst else (os.path.splitext(src_t)[0] + ".html")
        for p in (src_t, dst_t):
            jerr = check_file_jail(self.config, p)
            if jerr:
                return jerr
        if not os.path.isfile(src_t):
            return "[ERRO] apresentacao origem nao encontrada: %s" % src_t
        deck = OnixSlidesDeck.load(src_t)
        n = atomic_write_bytes(dst_t, deck.to_html_slideshow().encode("utf-8"))
        return "Slideshow HTML exportado: %s (%d bytes, %d slides)" % (dst_t, n, len(deck.slides))

    def do_export_pptx(self, src, dst="") -> str:
        src_t = _resolve_existing(src)
        dst_t = _resolve(dst) if dst else (os.path.splitext(src_t)[0] + ".pptx")
        for p in (src_t, dst_t):
            jerr = check_file_jail(self.config, p)
            if jerr:
                return jerr
        if not os.path.isfile(src_t):
            return "[ERRO] apresentacao origem nao encontrada: %s" % src_t
        deck = OnixSlidesDeck.load(src_t)
        n = export_pptx(deck, dst_t)
        return "PPTX exportado com sucesso: %s (%d bytes, %d slides)" % (dst_t, n, len(deck.slides))

    def do_export_pdf(self, src, dst="") -> str:
        src_t = _resolve_existing(src)
        dst_t = _resolve(dst) if dst else (os.path.splitext(src_t)[0] + ".pdf")
        for p in (src_t, dst_t):
            jerr = check_file_jail(self.config, p)
            if jerr:
                return jerr
        if not os.path.isfile(src_t):
            return "[ERRO] arquivo origem nao encontrado: %s" % src_t
        low = src_t.lower()
        if low.endswith((".onixsheet", ".xlsx", ".csv")):
            n = export_sheet_pdf(OnixCalcSheet.load(src_t), dst_t)
        elif low.endswith((".onixdeck", ".pptx")):
            n = export_deck_pdf(OnixSlidesDeck.load(src_t), dst_t)
        else:
            n = export_doc_pdf(OnixWriterDoc.load(src_t), dst_t)
        return "PDF exportado com sucesso: %s (%d bytes)" % (dst_t, n)

    def do_calc_pivot(self, path, group_col="H", value_col="G") -> str:
        target = _resolve_existing(path)
        jerr = check_file_jail(self.config, target)
        if jerr:
            return jerr
        if not os.path.isfile(target):
            return "[ERRO] planilha nao encontrada: %s" % target
        sheet = OnixCalcSheet.load(target)
        rows = sheet.pivot_summary(group_col=group_col, value_col=value_col)
        if not rows:
            return "Nenhum grupo numerico encontrado (%s / %s)." % (group_col, value_col)
        lines = ["=== Tabela Dinamica (Pivot %s por %s) ===" % (value_col.upper(), group_col.upper())]
        lines.append("  %-14s | %-5s | %-8s | %-8s | %-6s | %-6s" % ("Grupo", "Cont", "Soma", "Media", "Min", "Max"))
        for r in rows:
            lines.append("  %-14s | %-5d | %-8.2f | %-8.2f | %-6.2f | %-6.2f" % (r["group"][:14], r["count"], r["sum"], r["avg"], r["min"], r["max"]))
        return "\n".join(lines)

    def do_ai_formula(self, prompt: str = "") -> str:
        from onixos.office.ai_assistant import nl_to_calc_formula

        res = nl_to_calc_formula(prompt)
        if res["formula"]:
            return "Formula sugerida (IA Local Zero-Trust): %s\n  Explicacao: %s" % (res["formula"], res["explanation"])
        return "Diagnostico IA Calc: %s" % res["explanation"]

    def do_calc_chart_svg(self, path: str, label_col: str = "A", value_col: str = "G", kind: str = "bar") -> str:
        target = _resolve_existing(path)
        jerr = check_file_jail(self.config, target)
        if jerr:
            return jerr
        if not os.path.isfile(target):
            return "[ERRO] planilha nao encontrada: %s" % target
        sheet = OnixCalcSheet.load(target)
        return sheet.chart_svg(label_col=label_col, value_col=value_col, kind=kind)

    def do_deck_from_report(self, path: str = "onix_executivo.html") -> str:
        from onixos.office.engine import build_executive_deck_from_hub

        target = _resolve(path or "onix_executivo.html")
        jerr = check_file_jail(self.config, target)
        if jerr:
            return jerr
        hub = getattr(self, "_hub_ref", None)
        if hub is None:
            return "[ERRO] OnixSystemHub indisponivel para gerar deck executivo"
        deck = build_executive_deck_from_hub(hub)
        if target.lower().endswith(".pptx"):
            n = export_pptx(deck, target)
        elif target.lower().endswith(".onixdeck"):
            n = atomic_write_bytes(target, deck.to_json_bytes())
        else:
            n = atomic_write_bytes(target, deck.to_html_slideshow().encode("utf-8"))
        return "[OK] Apresentacao Executiva gerada da telemetria viva: %s (%d bytes, %d slides)" % (target, n, len(deck.slides))

    def do_sovereign_guard(self, path: str = "", text: str = "", fmt: str = "text") -> str:
        import json as _json
        from onixos.office.ai_assistant import audit_document_sovereign, format_sovereign_guard_report

        content = str(text or "")
        title = "texto-inline"
        if path:
            target = _resolve_existing(path)
            jerr = check_file_jail(self.config, target)
            if jerr:
                return jerr
            if not os.path.isfile(target):
                return "[ERRO] documento nao encontrado: %s" % target
            title = os.path.basename(target)
            if target.lower().endswith((".onixdoc", ".docx")):
                content = OnixWriterDoc.load(target).body
            else:
                with open(target, "r", encoding="utf-8", errors="replace") as fh:
                    content = fh.read(262144)
        if not content.strip():
            return "[ERRO] informe um arquivo ou texto para auditoria Sovereign Guard."
        rep = audit_document_sovereign(content, title=title)
        if str(fmt or "").strip().lower() == "json":
            return _json.dumps(rep, indent=2, ensure_ascii=True)
        return format_sovereign_guard_report(rep)
