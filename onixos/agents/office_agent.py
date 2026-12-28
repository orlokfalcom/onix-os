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
    export_docx,
    export_xlsx,
)
from onixos.security.permissions import check_file_jail


def _resolve(path) -> str:
    return os.path.abspath(os.path.expanduser(str(path or ".")))


class OfficeAgent(BaseAgent):
    name = "office"
    description = "Onix Office Suite (Writer DOCX, Calc XLSX/Formulas, Slides HTML)"
    capabilities = {
        "status",
        "new_doc",
        "export_docx",
        "calc_eval",
        "export_xlsx",
        "new_deck",
        "export_deck_html",
        "doc_stats",
    }

    def do_status(self) -> str:
        return "\n".join([
            "=== Onix Office Suite v1.1.0 (100% Python stdlib, Zero-Trust) ===",
            "  Onix Writer : .onixdoc, .md, .txt, .html, .docx (OpenXML Word)",
            "                Modelos: %s" % ", ".join(sorted(DOC_TEMPLATES)),
            "  Onix Calc   : .onixsheet, .csv, .xlsx (OpenXML Excel) + Graficos Colunas/Barras + Formatacao Condicional",
            "                Formulas: SOMA, SOMASE, MEDIA, MEDIANA, DESVPAD, MIN, MAX, CONT, CONTSE, SE, SEERRO,",
            "                          PROCV, PROCX, E, OU, NAO, MULT, ARRED, RAIZ, POTENCIA, CONCAT, ARRUMAR, HOJE",
            "                Modelos: %s" % ", ".join(sorted(SHEET_TEMPLATES)),
            "  Onix Slides : .onixdeck, slideshow .html interativo + Tela Cheia (F5)",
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
        src_t = _resolve(src)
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

    def do_doc_stats(self, path) -> str:
        target = _resolve(path)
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
            target = _resolve(path)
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
            src_t = _resolve(src)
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
        src_t = _resolve(src)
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
