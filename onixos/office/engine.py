"""Onix Office Engine - motor de documentos (Writer), planilhas (Calc) e slides (Impress).

100% Python stdlib (zero dependencias externas), com:
- Onix Writer : modelo .onixdoc (JSON + SHA-256), templates, estatisticas e exportacao real
                para Microsoft Word (.docx OpenXML), HTML estilizado, Markdown e TXT.
- Onix Calc   : motor de formulas avancado (SOMA/SUM, SOMASE/SUMIF, MEDIA/AVG, MEDIANA/MEDIAN,
                DESVPAD/STDEV, MIN, MAX, CONT/COUNT, CONTSE/COUNTIF, SE/IF, SEERRO/IFERROR,
                PROCV/VLOOKUP, PROCX/XLOOKUP, E/AND, OU/OR, NAO/NOT, MULT/PRODUCT, ARRED/ROUND,
                ABS, RAIZ/SQRT, POTENCIA/POWER, CONCAT, ARRUMAR/TRIM, ESQUERDA/LEFT, DIREITA/RIGHT,
                MAIUSCULA, HOJE), ordenacao por coluna, referencias A1:H20, CSV e .xlsx OpenXML.
- Onix Slides : apresentacoes multi-slide (.onixdeck), layouts, temas e exportacao para
                apresentacao HTML interativa navegavel por teclado (setas/tela cheia).
"""

import ast
import csv
import hashlib
import html
import io
import json
import math
import os
import re
import tempfile
import time
import zipfile
from xml.sax.saxutils import escape as xml_escape

CELL_REF_RE = re.compile(r"\b([A-Za-z]{1,2})(\d{1,3})\b")
RANGE_RE = re.compile(r"\b([A-Za-z]{1,2})(\d{1,3})\s*:\s*([A-Za-z]{1,2})(\d{1,3})\b")


def atomic_write_bytes(path: str, data: bytes) -> int:
    target = os.path.abspath(os.path.expanduser(path))
    parent = os.path.dirname(target) or "."
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".onix_off_", dir=parent)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        os.replace(tmp_path, target)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    return os.path.getsize(target)


def col_to_index(col: str) -> int:
    n = 0
    for ch in col.upper():
        n = n * 26 + (ord(ch) - ord("A") + 1)
    return n - 1


def index_to_col(idx: int) -> str:
    idx = int(idx)
    out = ""
    while True:
        idx, rem = divmod(idx, 26)
        out = chr(ord("A") + rem) + out
        if idx == 0:
            break
        idx -= 1
    return out


# =============================================================================
# 1. ONIX WRITER (PROCESSADOR DE TEXTO + EXPORTACAO DOCX / HTML / MD)
# =============================================================================

DOC_TEMPLATES = {
    "branco": {
        "title": "Novo Documento",
        "body": "# Novo Documento\n\nComece a escrever aqui...\n",
    },
    "relatorio": {
        "title": "Relatorio Executivo Onix OS",
        "body": (
            "# Relatorio Executivo\n\n"
            "## 1. Sumario Executivo\n"
            "Apresente os principais resultados, indicadores e decisoes estrategicas do periodo.\n\n"
            "## 2. Indicadores Chave\n"
            "- Disponibilidade operacional: 99.9%\n"
            "- Postura de seguranca Zero-Trust: 100%\n"
            "- Incidentes criticos resolvidos: 0 pendentes\n\n"
            "## 3. Proximos Passos\n"
            "1. Validar cronograma com as equipes tecnicas.\n"
            "2. Publicar auditoria trimestral assinada em SHA-256.\n"
        ),
    },
    "ata": {
        "title": "Ata de Reuniao",
        "body": (
            "# Ata de Reuniao\n\n"
            "Data: %s\n"
            "Participantes: Equipe Onix OS\n\n"
            "## Pauta\n"
            "- Revisao de entregas\n"
            "- Riscos e bloqueios\n"
            "- Definicao de responsaveis\n\n"
            "## Decisoes e Acoes\n"
            "- [ ] Acao 1 - Responsavel - Prazo\n"
            "- [ ] Acao 2 - Responsavel - Prazo\n"
        ) % time.strftime("%d/%m/%Y"),
    },
    "proposta": {
        "title": "Proposta Comercial",
        "body": (
            "# Proposta Comercial\n\n"
            "## Objetivo\n"
            "Fornecer solucao segura e auditavel baseada no Onix OS.\n\n"
            "## Escopo de Entrega\n"
            "- Implantacao e endurecimento Zero-Trust\n"
            "- Integracao de agentes e trilha criptografica SHA-256\n"
            "- Treinamento operacional e suporte dedicado\n\n"
            "## Investimento e Prazo\n"
            "Prazo estimado: 30 dias corridos.\n"
        ),
    },
    "tecnico": {
        "title": "Especificacao Tecnica",
        "body": (
            "# Especificacao Tecnica\n\n"
            "## Arquitetura\n"
            "Descreva componentes, contratos de interface, fluxo de dados e modelo de seguranca.\n\n"
            "## Requisitos Nao-Funcionais\n"
            "- Zero dependencias externas criticas\n"
            "- Escrita atomica e isolamento de falhas\n"
            "- Cobertura automatizada de testes\n"
        ),
    },
}


class OnixWriterDoc:
    def __init__(self, title: str = "Novo Documento", body: str = "", author: str = "Onix OS", styles: dict = None):
        self.title = title
        self.body = body
        self.author = author
        self.styles = dict(styles or {"font_family": "Segoe UI", "font_size": 11})
        self.updated_utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    @classmethod
    def from_template(cls, template_name: str = "branco", title: str = "") -> "OnixWriterDoc":
        tpl = DOC_TEMPLATES.get((template_name or "branco").strip().lower(), DOC_TEMPLATES["branco"])
        return cls(title=title or tpl["title"], body=tpl["body"])

    def sha256(self) -> str:
        return hashlib.sha256(self.body.encode("utf-8")).hexdigest()

    def stats(self) -> dict:
        text = self.body or ""
        words = re.findall(r"\S+", text)
        paragraphs = [p for p in text.splitlines() if p.strip()]
        read_min = max(1, int(math.ceil(len(words) / 200.0))) if words else 0
        return {
            "title": self.title,
            "words": len(words),
            "chars": len(text),
            "chars_no_space": len(re.sub(r"\s+", "", text)),
            "paragraphs": len(paragraphs),
            "lines": len(text.splitlines()),
            "reading_minutes": read_min,
            "sha256": self.sha256(),
        }

    def to_json_bytes(self) -> bytes:
        payload = {
            "format": "onixdoc/1.0",
            "title": self.title,
            "author": self.author,
            "updated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "styles": self.styles,
            "sha256": self.sha256(),
            "body": self.body,
        }
        return (json.dumps(payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")

    @classmethod
    def load(cls, path: str) -> "OnixWriterDoc":
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            raw = fh.read()
        if path.lower().endswith(".onixdoc"):
            data = json.loads(raw)
            return cls(
                title=str(data.get("title", os.path.basename(path))),
                body=str(data.get("body", "")),
                author=str(data.get("author", "Onix OS")),
                styles=data.get("styles") or {},
            )
        return cls(title=os.path.splitext(os.path.basename(path))[0], body=raw)

    def to_html(self) -> str:
        blocks = []
        in_list = False
        for raw_ln in self.body.splitlines():
            ln = raw_ln.strip()
            if not ln:
                if in_list:
                    blocks.append("</ul>")
                    in_list = False
                continue
            if ln.startswith("### "):
                if in_list:
                    blocks.append("</ul>")
                    in_list = False
                blocks.append("<h3>%s</h3>" % html.escape(ln[4:]))
            elif ln.startswith("## "):
                if in_list:
                    blocks.append("</ul>")
                    in_list = False
                blocks.append("<h2>%s</h2>" % html.escape(ln[3:]))
            elif ln.startswith("# "):
                if in_list:
                    blocks.append("</ul>")
                    in_list = False
                blocks.append("<h1>%s</h1>" % html.escape(ln[2:]))
            elif ln.startswith(("- ", "* ")):
                if not in_list:
                    blocks.append("<ul>")
                    in_list = True
                blocks.append("<li>%s</li>" % html.escape(ln[2:]))
            else:
                if in_list:
                    blocks.append("</ul>")
                    in_list = False
                esc = html.escape(ln)
                esc = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", esc)
                esc = re.sub(r"\*(.+?)\*", r"<em>\1</em>", esc)
                esc = re.sub(r"`(.+?)`", r"<code>\1</code>", esc)
                blocks.append("<p>%s</p>" % esc)
        if in_list:
            blocks.append("</ul>")
        return (
            "<!DOCTYPE html><html lang='pt-BR'><head><meta charset='utf-8'>"
            "<title>%s</title>"
            "<style>"
            "body{font-family:'Segoe UI',system-ui,sans-serif;max-width:820px;margin:40px auto;"
            "padding:32px 44px;color:#0f172a;background:#f8fafc;line-height:1.65;}"
            ".sheet{background:#ffffff;padding:42px 48px;border-radius:12px;"
            "box-shadow:0 8px 30px rgba(15,23,42,.08);border-top:4px solid #0ea5e9;}"
            "h1{color:#0f172a;border-bottom:2px solid #e2e8f0;padding-bottom:8px;}"
            "h2{color:#0369a1;margin-top:24px;}h3{color:#334155;}"
            "code{background:#f1f5f9;padding:2px 6px;border-radius:4px;font-family:Consolas,monospace;}"
            "footer{margin-top:32px;padding-top:12px;border-top:1px solid #e2e8f0;font-size:12px;color:#64748b;}"
            "</style></head><body><div class='sheet'>%s"
            "<footer>Gerado pelo Onix Office Writer | SHA-256: %s</footer>"
            "</div></body></html>"
        ) % (html.escape(self.title), "\n".join(blocks), self.sha256()[:16])


def export_docx(doc: OnixWriterDoc, out_path: str) -> int:
    """Exporta documento para arquivo .docx OpenXML valido (compativel com Word/LibreOffice)."""
    paragraphs_xml = []
    for raw_ln in doc.body.splitlines():
        ln = raw_ln.rstrip()
        if ln.startswith("### "):
            txt = xml_escape(ln[4:])
            paragraphs_xml.append(
                "<w:p><w:r><w:rPr><w:b/><w:sz w:val='26'/><w:color w:val='334155'/></w:rPr>"
                "<w:t xml:space='preserve'>%s</w:t></w:r></w:p>" % txt
            )
        elif ln.startswith("## "):
            txt = xml_escape(ln[3:])
            paragraphs_xml.append(
                "<w:p><w:r><w:rPr><w:b/><w:sz w:val='30'/><w:color w:val='0369A1'/></w:rPr>"
                "<w:t xml:space='preserve'>%s</w:t></w:r></w:p>" % txt
            )
        elif ln.startswith("# "):
            txt = xml_escape(ln[2:])
            paragraphs_xml.append(
                "<w:p><w:r><w:rPr><w:b/><w:sz w:val='36'/><w:color w:val='0F172A'/></w:rPr>"
                "<w:t xml:space='preserve'>%s</w:t></w:r></w:p>" % txt
            )
        elif ln.startswith(("- ", "* ")):
            txt = xml_escape("  * " + ln[2:])
            paragraphs_xml.append(
                "<w:p><w:r><w:t xml:space='preserve'>%s</w:t></w:r></w:p>" % txt
            )
        else:
            txt = xml_escape(ln)
            paragraphs_xml.append(
                "<w:p><w:r><w:t xml:space='preserve'>%s</w:t></w:r></w:p>" % txt
            )

    doc_xml = (
        "<?xml version='1.0' encoding='UTF-8' standalone='yes'?>"
        "<w:document xmlns:w='http://schemas.openxmlformats.org/wordprocessingml/2006/main'>"
        "<w:body>%s<w:sectPr/></w:body></w:document>"
    ) % "".join(paragraphs_xml)

    content_types = (
        "<?xml version='1.0' encoding='UTF-8' standalone='yes'?>"
        "<Types xmlns='http://schemas.openxmlformats.org/package/2006/content-types'>"
        "<Default Extension='rels' ContentType='application/vnd.openxmlformats-package.relationships+xml'/>"
        "<Default Extension='xml' ContentType='application/xml'/>"
        "<Override PartName='/word/document.xml' "
        "ContentType='application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml'/>"
        "</Types>"
    )
    rels = (
        "<?xml version='1.0' encoding='UTF-8' standalone='yes'?>"
        "<Relationships xmlns='http://schemas.openxmlformats.org/package/2006/relationships'>"
        "<Relationship Id='rId1' Type='http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument' "
        "Target='word/document.xml'/></Relationships>"
    )

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types.encode("utf-8"))
        zf.writestr("_rels/.rels", rels.encode("utf-8"))
        zf.writestr("word/document.xml", doc_xml.encode("utf-8"))
    return atomic_write_bytes(out_path, buf.getvalue())


# =============================================================================
# 2. ONIX CALC (PLANILHAS + MOTOR DE FORMULAS + EXPORTACAO XLSX / CSV)
# =============================================================================

SHEET_TEMPLATES = {
    "branco": {
        "title": "Nova Planilha",
        "cells": {},
    },
    "orcamento": {
        "title": "Orcamento Mensal",
        "cells": {
            "A1": "Categoria", "B1": "Previsto", "C1": "Realizado", "D1": "Diferenca", "E1": "Status",
            "A2": "Infraestrutura", "B2": "4500", "C2": "4200", "D2": "=B2-C2", "E2": '=SE(D2>=0,"OK","ESTOURO")',
            "A3": "Seguranca", "B3": "3200", "C3": "2950", "D3": "=B3-C3", "E3": '=SE(D3>=0,"OK","ESTOURO")',
            "A4": "Cloud / Rede", "B4": "2800", "C4": "3100", "D4": "=B4-C4", "E4": '=SE(D4>=0,"OK","ESTOURO")',
            "A5": "Licencas", "B5": "1500", "C5": "1200", "D5": "=B5-C5", "E5": '=SE(D5>=0,"OK","ESTOURO")',
            "A7": "TOTAL", "B7": "=SOMA(B2:B5)", "C7": "=SOMA(C2:C5)", "D7": "=SOMA(D2:D5)", "E7": '=SE(D7>=0,"DENTRO","ACIMA")',
            "A8": "MEDIA", "B8": "=MEDIA(B2:B5)", "C8": "=MEDIA(C2:C5)", "D8": "=MAX(D2:D5)", "E8": "=MIN(D2:D5)",
        },
    },
    "kpis": {
        "title": "Controle de KPIs & Metas",
        "cells": {
            "A1": "Indicador", "B1": "Meta", "C1": "Atual", "D1": "Atingimento %", "E1": "Resultado",
            "A2": "Uptime", "B2": "99", "C2": "99.8", "D2": "=ARRED((C2/B2)*100,1)", "E2": '=SE(C2>=B2,"ATINGIDO","ABAIXO")',
            "A3": "Hardening", "B3": "95", "C3": "100", "D3": "=ARRED((C3/B3)*100,1)", "E3": '=SE(C3>=B3,"ATINGIDO","ABAIXO")',
            "A4": "Cobertura", "B4": "90", "C4": "94", "D4": "=ARRED((C4/B4)*100,1)", "E4": '=SE(C4>=B4,"ATINGIDO","ABAIXO")',
            "A6": "MEDIA GERAL", "B6": "=MEDIA(B2:B4)", "C6": "=MEDIA(C2:C4)", "D6": "=ARRED(MEDIA(D2:D4),1)", "E6": "=CONT(C2:C4)",
        },
    },
    "benchmark_so": {
        "title": "Benchmark Melhores SOs do Mundo",
        "cells": {
            "A1": "Sistema OS", "B1": "Isolamento", "C1": "Imutabil.", "D1": "Desempenho",
            "E1": "UX/Office", "F1": "Gov. IA", "G1": "Media", "H1": "Nivel",
            "A2": "Qubes OS", "B2": "10", "C2": "8", "D2": "6.5", "E2": "6.5", "F2": "7",
            "G2": "=ARRED(MEDIA(B2:F2),1)", "H2": '=SE(G2>=9,"ELITE",SE(G2>=8,"ALTO","PADRAO"))',
            "A3": "OpenBSD", "B3": "9.5", "C3": "8.5", "D3": "7.5", "E3": "5.5", "F3": "6",
            "G3": "=ARRED(MEDIA(B3:F3),1)", "H3": '=SE(G3>=9,"ELITE",SE(G3>=8,"ALTO","PADRAO"))',
            "A4": "NixOS", "B4": "8", "C4": "10", "D4": "8.5", "E4": "7", "F4": "7.5",
            "G4": "=ARRED(MEDIA(B4:F4),1)", "H4": '=SE(G4>=9,"ELITE",SE(G4>=8,"ALTO","PADRAO"))',
            "A5": "Fedora Silverblue", "B5": "8.5", "C5": "9.5", "D5": "8.5", "E5": "8.5", "F5": "7",
            "G5": "=ARRED(MEDIA(B5:F5),1)", "H5": '=SE(G5>=9,"ELITE",SE(G5>=8,"ALTO","PADRAO"))',
            "A6": "macOS", "B6": "8.5", "C6": "9", "D6": "9.5", "E6": "9.5", "F6": "8",
            "G6": "=ARRED(MEDIA(B6:F6),1)", "H6": '=SE(G6>=9,"ELITE",SE(G6>=8,"ALTO","PADRAO"))',
            "A7": "Windows 11", "B7": "7.5", "C7": "6.5", "D7": "9", "E7": "9.5", "F7": "8.5",
            "G7": "=ARRED(MEDIA(B7:F7),1)", "H7": '=SE(G7>=9,"ELITE",SE(G7>=8,"ALTO","PADRAO"))',
            "A8": "Debian Linux", "B8": "8", "C8": "7.5", "D8": "9.5", "E8": "8", "F8": "7.5",
            "G8": "=ARRED(MEDIA(B8:F8),1)", "H8": '=SE(G8>=9,"ELITE",SE(G8>=8,"ALTO","PADRAO"))',
            "A9": "FreeBSD", "B9": "9", "C9": "8", "D9": "9", "E9": "6", "F9": "6.5",
            "G9": "=ARRED(MEDIA(B9:F9),1)", "H9": '=SE(G9>=9,"ELITE",SE(G9>=8,"ALTO","PADRAO"))',
            "A10": "GrapheneOS", "B10": "10", "C10": "9.5", "D10": "8.5", "E10": "7", "F10": "6.5",
            "G10": "=ARRED(MEDIA(B10:F10),1)", "H10": '=SE(G10>=9,"ELITE",SE(G10>=8,"ALTO","PADRAO"))',
            "A11": "Onix OS", "B11": "9.5", "C11": "9", "D11": "9", "E11": "9", "F11": "10",
            "G11": "=ARRED(MEDIA(B11:F11),1)", "H11": '=SE(G11>=9,"ELITE",SE(G11>=8,"ALTO","PADRAO"))',
            "A13": "MEDIA GERAL",
            "B13": "=ARRED(MEDIA(B2:B11),1)", "C13": "=ARRED(MEDIA(C2:C11),1)",
            "D13": "=ARRED(MEDIA(D2:D11),1)", "E13": "=ARRED(MEDIA(E2:E11),1)",
            "F13": "=ARRED(MEDIA(F2:F11),1)", "G13": "=ARRED(MEDIA(G2:G11),1)",
            "H13": '=CONCAT("ELITE: ",CONTSE(H2:H11,"ELITE"))',
            "A14": "MEDIANA",
            "B14": "=ARRED(MEDIANA(B2:B11),1)", "C14": "=ARRED(MEDIANA(C2:C11),1)",
            "D14": "=ARRED(MEDIANA(D2:D11),1)", "E14": "=ARRED(MEDIANA(E2:E11),1)",
            "F14": "=ARRED(MEDIANA(F2:F11),1)", "G14": "=ARRED(MEDIANA(G2:G11),1)",
            "H14": '=CONCAT("ALTO: ",CONTSE(H2:H11,"ALTO"))',
            "A15": "MAXIMO",
            "B15": "=MAX(B2:B11)", "C15": "=MAX(C2:C11)", "D15": "=MAX(D2:D11)",
            "E15": "=MAX(E2:E11)", "F15": "=MAX(F2:F11)", "G15": "=MAX(G2:G11)",
            "H15": '=PROCX(MAX(G2:G11),G2:G11,A2:A11,"N/D")',
            "A16": "MINIMO",
            "B16": "=MIN(B2:B11)", "C16": "=MIN(C2:C11)", "D16": "=MIN(D2:D11)",
            "E16": "=MIN(E2:E11)", "F16": "=MIN(F2:F11)", "G16": "=MIN(G2:G11)",
            "H16": '=CONCAT("DP: ",ARRED(DESVPAD(G2:G11),2))',
        },
    },
}


def _to_number(val):
    if isinstance(val, bool):
        return float(int(val))
    if isinstance(val, (int, float)):
        return float(val)
    s = str(val or "").strip().replace(",", ".")
    if not s:
        return None
    try:
        return float(s)
    except ValueError:
        return None


def _flatten_nums(args) -> list:
    out = []
    for item in args:
        if isinstance(item, list):
            out.extend(_flatten_nums(item))
        else:
            n = _to_number(item)
            if n is not None:
                out.append(n)
    return out


def _flatten_all(args) -> list:
    out = []
    for item in args:
        if isinstance(item, list):
            out.extend(_flatten_all(item))
        else:
            out.append(item)
    return out


class RangeMatrix(list):
    """Lista plana de valores de um intervalo A1:D5 preservando a matriz 2D (.rows)."""

    def __init__(self, flat_vals: list, rows: list):
        super().__init__(flat_vals)
        self.rows = rows


def _values_equal(a, b) -> bool:
    na, nb = _to_number(a), _to_number(b)
    if na is not None and nb is not None:
        return abs(na - nb) < 1e-9
    return str(a).strip().lower() == str(b).strip().lower()


def _match_criteria(val, criteria) -> bool:
    crit_s = str(criteria).strip()
    for op in (">=", "<=", "<>", "!=", ">", "<", "="):
        if crit_s.startswith(op):
            rhs = crit_s[len(op):].strip()
            nv, nr = _to_number(val), _to_number(rhs)
            if nv is not None and nr is not None:
                if op == ">=":
                    return nv >= nr
                if op == "<=":
                    return nv <= nr
                if op in ("<>", "!="):
                    return abs(nv - nr) >= 1e-9
                if op == ">":
                    return nv > nr
                if op == "<":
                    return nv < nr
                return abs(nv - nr) < 1e-9
            sv, sr = str(val).strip().lower(), rhs.lower()
            if op in ("<>", "!="):
                return sv != sr
            if op == "=":
                return sv == sr
            return False
    if "*" in crit_s:
        pat = "^" + re.escape(crit_s).replace(r"\*", ".*") + "$"
        return bool(re.match(pat, str(val).strip(), re.IGNORECASE))
    return _values_equal(val, criteria)


class FormulaEngine:
    """Avaliador seguro de formulas de planilha (sem eval arbitrario; AST restrita)."""

    def __init__(self, cells: dict):
        self.cells = {k.upper(): str(v) for k, v in (cells or {}).items()}
        self._cache = {}

    def expand_range(self, c1: str, r1: int, c2: str, r2: int, visiting: set) -> RangeMatrix:
        ci1, ci2 = sorted((col_to_index(c1), col_to_index(c2)))
        ri1, ri2 = sorted((int(r1), int(r2)))
        flat = []
        rows = []
        for r in range(ri1, ri2 + 1):
            row_vals = []
            for c in range(ci1, ci2 + 1):
                ref = "%s%d" % (index_to_col(c), r)
                v = self.evaluate_cell(ref, visiting)
                flat.append(v)
                row_vals.append(v)
            rows.append(row_vals)
        return RangeMatrix(flat, rows)

    def evaluate_cell(self, ref: str, visiting: set = None):
        key = ref.upper()
        if key in self._cache:
            return self._cache[key]
        visiting = set() if visiting is None else visiting
        if key in visiting:
            return "#CIRC!"
        raw = self.cells.get(key, "")
        if not raw:
            return ""
        if not raw.startswith("="):
            num = _to_number(raw)
            val = num if num is not None else raw
            self._cache[key] = val
            return val
        visiting.add(key)
        try:
            val = self.evaluate_formula(raw, visiting)
        finally:
            visiting.discard(key)
        self._cache[key] = val
        return val

    def evaluate_formula(self, formula: str, visiting: set = None):
        visiting = set() if visiting is None else visiting
        expr = (formula or "").strip()
        if expr.startswith("="):
            expr = expr[1:].strip()
        if not expr:
            return ""

        # Separa literais de string ANTES de normalizar operadores, intervalos e referencias
        tokens = re.split(r'("[^"]*"|\'[^\']*\')', expr)
        for i in range(0, len(tokens), 2):
            seg = tokens[i]
            seg = seg.replace("<>", "!=").replace("^", "**")
            seg = re.sub(r"(?<![<>=!])=(?!=)", "==", seg)
            seg = RANGE_RE.sub(
                lambda m: '__RANGE("%s",%s,"%s",%s)' % (m.group(1), m.group(2), m.group(3), m.group(4)),
                seg,
            )
            seg = CELL_REF_RE.sub(
                lambda m: '__CELL("%s%s")' % (m.group(1).upper(), m.group(2)),
                seg,
            )
            tokens[i] = seg
        py_expr = "".join(tokens)

        try:
            tree = ast.parse(py_expr, mode="eval")
        except SyntaxError:
            return "#SINTAXE!"

        try:
            res = self._eval_node(tree.body, visiting)
            if isinstance(res, float) and res.is_integer():
                return int(res)
            return res
        except ZeroDivisionError:
            return "#DIV/0!"
        except Exception:
            return "#ERRO!"

    def _call_func(self, name: str, args: list):
        fn = name.upper()
        if fn in ("SUM", "SOMA"):
            return sum(_flatten_nums(args))
        if fn in ("SUMIF", "SOMASE"):
            if len(args) < 2:
                return 0
            crit_vals = _flatten_all([args[0]])
            criteria = args[1]
            sum_vals = _flatten_all([args[2]]) if len(args) > 2 else crit_vals
            total = 0.0
            for idx, cv in enumerate(crit_vals):
                if _match_criteria(cv, criteria) and idx < len(sum_vals):
                    n = _to_number(sum_vals[idx])
                    if n is not None:
                        total += n
            return total
        if fn in ("COUNTIF", "CONTSE"):
            if len(args) < 2:
                return 0
            return sum(1 for v in _flatten_all([args[0]]) if _match_criteria(v, args[1]))
        if fn in ("AVG", "AVERAGE", "MEDIA"):
            nums = _flatten_nums(args)
            return (sum(nums) / len(nums)) if nums else 0
        if fn in ("MEDIAN", "MEDIANA"):
            nums = sorted(_flatten_nums(args))
            if not nums:
                return 0
            mid = len(nums) // 2
            return nums[mid] if len(nums) % 2 == 1 else (nums[mid - 1] + nums[mid]) / 2.0
        if fn in ("STDEV", "DESVPAD"):
            nums = _flatten_nums(args)
            if len(nums) < 2:
                return 0
            mean = sum(nums) / len(nums)
            var = sum((x - mean) ** 2 for x in nums) / (len(nums) - 1)
            return math.sqrt(var)
        if fn in ("PRODUCT", "MULT"):
            nums = _flatten_nums(args)
            if not nums:
                return 0
            prod = 1.0
            for x in nums:
                prod *= x
            return prod
        if fn in ("MIN", "MINIMO"):
            nums = _flatten_nums(args)
            return min(nums) if nums else 0
        if fn in ("MAX", "MAXIMO"):
            nums = _flatten_nums(args)
            return max(nums) if nums else 0
        if fn in ("COUNT", "CONT"):
            return len(_flatten_nums(args))
        if fn in ("COUNTA", "CONTVAL"):
            return sum(1 for v in _flatten_all(args) if str(v).strip() != "")
        if fn in ("IF", "SE"):
            cond = bool(args[0]) if args else False
            return args[1] if cond and len(args) > 1 else (args[2] if len(args) > 2 else "")
        if fn in ("AND", "E"):
            return all(bool(v) for v in _flatten_all(args)) if args else False
        if fn in ("OR", "OU"):
            return any(bool(v) for v in _flatten_all(args)) if args else False
        if fn in ("NOT", "NAO"):
            return not bool(args[0]) if args else True
        if fn in ("VLOOKUP", "PROCV"):
            if len(args) < 3 or not isinstance(args[1], RangeMatrix):
                return "#N/D"
            needle = args[0]
            table = args[1].rows
            col_i = int(_to_number(args[2]) or 1) - 1
            for row in table:
                if row and _values_equal(row[0], needle):
                    if 0 <= col_i < len(row):
                        return row[col_i]
                    return "#REF!"
            return "#N/D"
        if fn in ("XLOOKUP", "PROCX"):
            if len(args) < 3:
                return "#N/D"
            needle = args[0]
            l_vals = _flatten_all([args[1]])
            r_vals = _flatten_all([args[2]])
            not_found = args[3] if len(args) > 3 else "#N/D"
            for idx, v in enumerate(l_vals):
                if _values_equal(v, needle) and idx < len(r_vals):
                    return r_vals[idx]
            return not_found
        if fn in ("ROUND", "ARRED"):
            n = _to_number(args[0]) if args else 0.0
            d = int(_to_number(args[1]) or 0) if len(args) > 1 else 0
            return round(n or 0.0, d)
        if fn == "ABS":
            return abs(_to_number(args[0]) or 0.0) if args else 0
        if fn in ("SQRT", "RAIZ"):
            return math.sqrt(_to_number(args[0]) or 0.0) if args else 0
        if fn in ("POWER", "POTENCIA"):
            a = _to_number(args[0]) or 0.0
            b = _to_number(args[1]) or 0.0 if len(args) > 1 else 1.0
            return a ** b
        if fn == "LEN":
            return len(str(args[0])) if args else 0
        if fn in ("UPPER", "MAIUSCULA"):
            return str(args[0]).upper() if args else ""
        if fn in ("LOWER", "MINUSCULA"):
            return str(args[0]).lower() if args else ""
        if fn in ("TRIM", "ARRUMAR"):
            return " ".join(str(args[0]).split()) if args else ""
        if fn in ("LEFT", "ESQUERDA"):
            s = str(args[0]) if args else ""
            n = int(_to_number(args[1]) or 1) if len(args) > 1 else 1
            return s[:max(0, n)]
        if fn in ("RIGHT", "DIREITA"):
            s = str(args[0]) if args else ""
            n = int(_to_number(args[1]) or 1) if len(args) > 1 else 1
            return s[-n:] if n > 0 else ""
        if fn == "CONCAT":
            return "".join(str(v) for v in _flatten_all(args))
        if fn in ("TODAY", "HOJE"):
            return time.strftime("%d/%m/%Y")
        raise ValueError("funcao desconhecida: %s" % fn)

    def _eval_node(self, node, visiting: set):
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Name):
            up = node.id.upper()
            if up in ("TRUE", "VERDADEIRO"):
                return True
            if up in ("FALSE", "FALSO"):
                return False
            raise ValueError("identificador nao suportado: %s" % node.id)
        if isinstance(node, ast.UnaryOp):
            val = _to_number(self._eval_node(node.operand, visiting)) or 0.0
            if isinstance(node.op, ast.UAdd):
                return +val
            if isinstance(node.op, ast.USub):
                return -val
            raise ValueError("operador unario nao permitido")
        if isinstance(node, ast.BinOp):
            left = self._eval_node(node.left, visiting)
            right = self._eval_node(node.right, visiting)
            if isinstance(node.op, ast.Add) and (isinstance(left, str) or isinstance(right, str)):
                return str(left) + str(right)
            ln = _to_number(left)
            rn = _to_number(right)
            if ln is None or rn is None:
                raise ValueError("valor nao numerico")
            if isinstance(node.op, ast.Add):
                return ln + rn
            if isinstance(node.op, ast.Sub):
                return ln - rn
            if isinstance(node.op, ast.Mult):
                return ln * rn
            if isinstance(node.op, ast.Div):
                return ln / rn
            if isinstance(node.op, ast.Pow):
                return ln ** rn
            raise ValueError("operador binario nao permitido")
        if isinstance(node, ast.Compare):
            left = self._eval_node(node.left, visiting)
            for op, comp in zip(node.ops, node.comparators):
                right = self._eval_node(comp, visiting)
                ln, rn = _to_number(left), _to_number(right)
                a, b = (ln, rn) if (ln is not None and rn is not None) else (str(left), str(right))
                if isinstance(op, ast.Eq) and not (a == b):
                    return False
                elif isinstance(op, ast.NotEq) and not (a != b):
                    return False
                elif isinstance(op, ast.Lt) and not (a < b):
                    return False
                elif isinstance(op, ast.LtE) and not (a <= b):
                    return False
                elif isinstance(op, ast.Gt) and not (a > b):
                    return False
                elif isinstance(op, ast.GtE) and not (a >= b):
                    return False
                left = right
            return True
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            fname = node.func.id
            if fname == "__CELL":
                ref = self._eval_node(node.args[0], visiting)
                val = self.evaluate_cell(str(ref), visiting)
                if val == "#CIRC!":
                    raise ValueError("ciclo")
                return 0 if val == "" else val
            if fname == "__RANGE":
                c1 = self._eval_node(node.args[0], visiting)
                r1 = self._eval_node(node.args[1], visiting)
                c2 = self._eval_node(node.args[2], visiting)
                r2 = self._eval_node(node.args[3], visiting)
                return self.expand_range(str(c1), int(r1), str(c2), int(r2), visiting)
            if fname.upper() in ("IFERROR", "SEERRO"):
                if not node.args:
                    return ""
                fallback = self._eval_node(node.args[1], visiting) if len(node.args) > 1 else ""
                try:
                    val = self._eval_node(node.args[0], visiting)
                    if isinstance(val, str) and val.startswith("#"):
                        return fallback
                    return val
                except Exception:
                    return fallback
            eval_args = [self._eval_node(a, visiting) for a in node.args]
            return self._call_func(fname, eval_args)
        raise ValueError("expressao nao suportada")


class OnixCalcSheet:
    def __init__(self, title: str = "Nova Planilha", cells: dict = None, rows: int = 20, cols: int = 8):
        self.title = title
        self.rows = rows
        self.cols = cols
        self.cells = {k.upper(): str(v) for k, v in (cells or {}).items() if str(v) != ""}

    @classmethod
    def from_template(cls, template_name: str = "branco", title: str = "") -> "OnixCalcSheet":
        tpl = SHEET_TEMPLATES.get((template_name or "branco").strip().lower(), SHEET_TEMPLATES["branco"])
        return cls(title=title or tpl["title"], cells=dict(tpl["cells"]))

    def set_cell(self, ref: str, value: str) -> None:
        key = ref.upper()
        val = str(value or "")
        if val == "":
            self.cells.pop(key, None)
        else:
            self.cells[key] = val

    def evaluate_all(self) -> dict:
        eng = FormulaEngine(self.cells)
        out = {}
        for ref in self.cells:
            out[ref] = eng.evaluate_cell(ref)
        return out

    def sort_by_column(self, col_letter: str, start_row: int = 2, end_row: int = None, descending: bool = False) -> int:
        """Ordena bloco contiguo de linhas pela coluna escolhida ajustando formulas da linha."""
        col_up = str(col_letter or "A").strip().upper()
        summary_tokens = {"TOTAL", "MEDIA", "MEDIA GERAL", "MEDIANA", "MAXIMO", "MINIMO"}
        evaluated = self.evaluate_all()

        # Coleta todas as colunas existentes
        all_cols = set()
        max_r = start_row
        for ref in self.cells:
            m = CELL_REF_RE.fullmatch(ref)
            if m:
                all_cols.add(m.group(1).upper())
                max_r = max(max_r, int(m.group(2)))

        stop_r = end_row if end_row is not None else max_r
        row_indices = []
        for r in range(start_row, stop_r + 1):
            has_any = any(("%s%d" % (c, r)) in self.cells for c in all_cols)
            if not has_any:
                break
            a_val = str(self.cells.get("A%d" % r, "")).strip().upper()
            if a_val in summary_tokens:
                break
            row_indices.append(r)

        if len(row_indices) < 2:
            return 0

        def _row_key(r):
            v = evaluated.get("%s%d" % (col_up, r), "")
            n = _to_number(v)
            if n is not None:
                return (0, n, "")
            return (1, 0.0, str(v).strip().lower())

        snapshot = {}
        for r in row_indices:
            snapshot[r] = {c: self.cells.get("%s%d" % (c, r), "") for c in all_cols}

        non_empty = [r for r in row_indices if str(evaluated.get("%s%d" % (col_up, r), "")).strip() != ""]
        empty_rows = [r for r in row_indices if str(evaluated.get("%s%d" % (col_up, r), "")).strip() == ""]
        ordered = sorted(non_empty, key=_row_key, reverse=descending) + empty_rows
        for target_r, src_r in zip(row_indices, ordered):
            for c in all_cols:
                raw = snapshot[src_r].get(c, "")
                if raw.startswith("=") and src_r != target_r:
                    parts = re.split(r'("[^"]*"|\'[^\']*\')', raw)
                    for idx_p in range(0, len(parts), 2):
                        parts[idx_p] = re.sub(
                            r"\b([A-Za-z]{1,2})%d\b" % src_r,
                            lambda m: "%s%d" % (m.group(1).upper(), target_r),
                            parts[idx_p],
                        )
                    raw = "".join(parts)
                self.set_cell("%s%d" % (c, target_r), raw)
        return len(row_indices)

    def to_json_bytes(self) -> bytes:
        payload = {
            "format": "onixsheet/1.0",
            "title": self.title,
            "updated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "rows": self.rows,
            "cols": self.cols,
            "cells": dict(sorted(self.cells.items())),
        }
        return (json.dumps(payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")

    def to_csv_bytes(self) -> bytes:
        vals = self.evaluate_all()
        max_r, max_c = 1, 1
        for ref in self.cells:
            m = CELL_REF_RE.fullmatch(ref)
            if m:
                max_c = max(max_c, col_to_index(m.group(1)) + 1)
                max_r = max(max_r, int(m.group(2)))
        buf = io.StringIO()
        writer = csv.writer(buf)
        for r in range(1, max_r + 1):
            row_vals = [vals.get("%s%d" % (index_to_col(c), r), "") for c in range(max_c)]
            writer.writerow(row_vals)
        return buf.getvalue().encode("utf-8")

    @classmethod
    def load(cls, path: str) -> "OnixCalcSheet":
        if path.lower().endswith(".csv"):
            cells = {}
            with open(path, "r", encoding="utf-8", errors="replace", newline="") as fh:
                for r_idx, row in enumerate(csv.reader(fh), 1):
                    for c_idx, val in enumerate(row):
                        if val.strip() != "":
                            cells["%s%d" % (index_to_col(c_idx), r_idx)] = val
            return cls(title=os.path.splitext(os.path.basename(path))[0], cells=cells)
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            data = json.load(fh)
        return cls(
            title=str(data.get("title", os.path.basename(path))),
            cells=data.get("cells") or {},
            rows=int(data.get("rows", 20)),
            cols=int(data.get("cols", 8)),
        )


_PT_TO_EXCEL_FUNCS = (
    ("SOMASE", "SUMIF"),
    ("SOMA", "SUM"),
    ("CONTSE", "COUNTIF"),
    ("CONTVAL", "COUNTA"),
    ("CONT", "COUNT"),
    ("MEDIANA", "MEDIAN"),
    ("MEDIA", "AVERAGE"),
    ("DESVPAD", "STDEV"),
    ("MINIMO", "MIN"),
    ("MAXIMO", "MAX"),
    ("SEERRO", "IFERROR"),
    ("SE", "IF"),
    ("PROCV", "VLOOKUP"),
    ("PROCX", "_xlfn.XLOOKUP"),
    ("XLOOKUP", "_xlfn.XLOOKUP"),
    ("CONCAT", "CONCATENATE"),
    ("ARRED", "ROUND"),
    ("RAIZ", "SQRT"),
    ("POTENCIA", "POWER"),
    ("MULT", "PRODUCT"),
    ("MAIUSCULA", "UPPER"),
    ("MINUSCULA", "LOWER"),
    ("ARRUMAR", "TRIM"),
    ("ESQUERDA", "LEFT"),
    ("DIREITA", "RIGHT"),
    ("HOJE", "TODAY"),
    ("NAO", "NOT"),
    ("OU", "OR"),
    ("E", "AND"),
)


def _formula_to_excel(formula_body: str) -> str:
    """Converte nomes de funcoes em portugues para OpenXML Excel padrao."""
    tokens = re.split(r'("[^"]*")', formula_body)
    for i in range(0, len(tokens), 2):
        seg = tokens[i]
        for pt, en in _PT_TO_EXCEL_FUNCS:
            seg = re.sub(r"\b%s(?=\s*\()" % pt, en, seg, flags=re.IGNORECASE)
        tokens[i] = seg
    return "".join(tokens)


def export_xlsx(sheet: OnixCalcSheet, out_path: str) -> int:
    """Exporta planilha para arquivo .xlsx OpenXML valido (compativel com Excel/LibreOffice)."""
    evaluated = sheet.evaluate_all()
    rows_map = {}
    for ref, raw in sheet.cells.items():
        m = CELL_REF_RE.fullmatch(ref)
        if not m:
            continue
        rnum = int(m.group(2))
        cidx = col_to_index(m.group(1))
        rows_map.setdefault(rnum, []).append((cidx, ref, raw, evaluated.get(ref, "")))

    row_xml_parts = []
    for rnum in sorted(rows_map):
        cells_xml = []
        for _, ref, raw, val in sorted(rows_map[rnum]):
            num = _to_number(val)
            if raw.startswith("="):
                f_txt = xml_escape(_formula_to_excel(raw[1:]))
                if num is not None:
                    cells_xml.append("<c r='%s'><f>%s</f><v>%s</v></c>" % (ref, f_txt, val))
                else:
                    cells_xml.append(
                        "<c r='%s' t='str'><f>%s</f><v>%s</v></c>"
                        % (ref, f_txt, xml_escape(str(val)))
                    )
            elif num is not None:
                cells_xml.append("<c r='%s'><v>%s</v></c>" % (ref, val))
            else:
                cells_xml.append(
                    "<c r='%s' t='inlineStr'><is><t>%s</t></is></c>"
                    % (ref, xml_escape(str(val)))
                )
        row_xml_parts.append("<row r='%d'>%s</row>" % (rnum, "".join(cells_xml)))

    sheet_xml = (
        "<?xml version='1.0' encoding='UTF-8' standalone='yes'?>"
        "<worksheet xmlns='http://schemas.openxmlformats.org/spreadsheetml/2006/main'>"
        "<sheetData>%s</sheetData></worksheet>"
    ) % "".join(row_xml_parts)

    workbook_xml = (
        "<?xml version='1.0' encoding='UTF-8' standalone='yes'?>"
        "<workbook xmlns='http://schemas.openxmlformats.org/spreadsheetml/2006/main' "
        "xmlns:r='http://schemas.openxmlformats.org/officeDocument/2006/relationships'>"
        "<sheets><sheet name='%s' sheetId='1' r:id='rId1'/></sheets></workbook>"
    ) % xml_escape((sheet.title or "Planilha")[:31])

    wb_rels = (
        "<?xml version='1.0' encoding='UTF-8' standalone='yes'?>"
        "<Relationships xmlns='http://schemas.openxmlformats.org/package/2006/relationships'>"
        "<Relationship Id='rId1' Type='http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet' "
        "Target='worksheets/sheet1.xml'/></Relationships>"
    )
    root_rels = (
        "<?xml version='1.0' encoding='UTF-8' standalone='yes'?>"
        "<Relationships xmlns='http://schemas.openxmlformats.org/package/2006/relationships'>"
        "<Relationship Id='rId1' Type='http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument' "
        "Target='xl/workbook.xml'/></Relationships>"
    )
    content_types = (
        "<?xml version='1.0' encoding='UTF-8' standalone='yes'?>"
        "<Types xmlns='http://schemas.openxmlformats.org/package/2006/content-types'>"
        "<Default Extension='rels' ContentType='application/vnd.openxmlformats-package.relationships+xml'/>"
        "<Default Extension='xml' ContentType='application/xml'/>"
        "<Override PartName='/xl/workbook.xml' "
        "ContentType='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml'/>"
        "<Override PartName='/xl/worksheets/sheet1.xml' "
        "ContentType='application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml'/>"
        "</Types>"
    )

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types.encode("utf-8"))
        zf.writestr("_rels/.rels", root_rels.encode("utf-8"))
        zf.writestr("xl/workbook.xml", workbook_xml.encode("utf-8"))
        zf.writestr("xl/_rels/workbook.xml.rels", wb_rels.encode("utf-8"))
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml.encode("utf-8"))
    return atomic_write_bytes(out_path, buf.getvalue())


# =============================================================================
# 3. ONIX SLIDES / IMPRESS (APRESENTACOES + EXPORTACAO HTML INTERATIVA)
# =============================================================================

DECK_THEMES = {
    "cyber": {"bg": "#09101E", "accent": "#22D3EE", "fg": "#F1F5F9", "muted": "#94A3B8"},
    "light": {"bg": "#F8FAFC", "accent": "#0284C7", "fg": "#0F172A", "muted": "#475569"},
    "emerald": {"bg": "#061510", "accent": "#34D399", "fg": "#ECFDF5", "muted": "#86B5A4"},
    "royal": {"bg": "#141126", "accent": "#A78BFA", "fg": "#F5F3FF", "muted": "#A5A1C2"},
}

DECK_TEMPLATES = {
    "pitch": {
        "title": "Apresentacao Executiva Onix OS",
        "theme": "cyber",
        "slides": [
            {
                "layout": "cover",
                "title": "ONIX OS - Plataforma Zero-Trust",
                "subtitle": "A IA Decide. O Sistema Executa. A Politica Governa.",
                "bullets": [],
            },
            {
                "layout": "bullets",
                "title": "Pilares de Seguranca",
                "subtitle": "Protecao nativa do kernel ate os agentes",
                "bullets": [
                    "Politica deny-by-default e confirmacao humana s/N",
                    "Trilha de auditoria criptografica SHA-256 encadeada",
                    "Sandbox C11 (Seccomp-BPF + Landlock) e motor Rust/C#",
                    "Onix Office Suite exclusivo 100% offline e auditavel",
                ],
            },
            {
                "layout": "bullets",
                "title": "Proximos Marcos",
                "subtitle": "Roadmap de implantacao",
                "bullets": [
                    "Instalacao bare-metal com LUKS2 + UEFI Secure Boot",
                    "Integracao de LLM privado via integrations/onix_core.py",
                    "Monitoramento continuo SIEM via API JSON e Web HUD",
                ],
            },
        ],
    },
    "soc": {
        "title": "Relatorio de Postura SOC",
        "theme": "emerald",
        "slides": [
            {
                "layout": "cover",
                "title": "Revisao de Seguranca SOC",
                "subtitle": "Auditoria Defensiva & Contra-Espionagem",
                "bullets": [],
            },
            {
                "layout": "bullets",
                "title": "Resumo de Controles",
                "subtitle": "Indicadores do periodo",
                "bullets": [
                    "Integridade FIM SHA-256: 100% verificada",
                    "Canarios / Honeytokens: 0 violacoes detectadas",
                    "Hardening de Kernel KSPP/CIS aplicado",
                ],
            },
        ],
    },
}


class OnixSlidesDeck:
    def __init__(self, title: str = "Nova Apresentacao", theme: str = "cyber", slides: list = None):
        self.title = title
        self.theme = theme if theme in DECK_THEMES else "cyber"
        self.slides = list(slides) if slides else [
            {"layout": "cover", "title": title, "subtitle": "Criado no Onix Office Slides", "bullets": []}
        ]

    @classmethod
    def from_template(cls, template_name: str = "pitch", title: str = "") -> "OnixSlidesDeck":
        tpl = DECK_TEMPLATES.get((template_name or "pitch").strip().lower(), DECK_TEMPLATES["pitch"])
        slides_copy = [
            {
                "layout": s.get("layout", "bullets"),
                "title": s.get("title", ""),
                "subtitle": s.get("subtitle", ""),
                "bullets": list(s.get("bullets", [])),
            }
            for s in tpl["slides"]
        ]
        return cls(title=title or tpl["title"], theme=tpl["theme"], slides=slides_copy)

    def to_json_bytes(self) -> bytes:
        payload = {
            "format": "onixdeck/1.0",
            "title": self.title,
            "theme": self.theme,
            "updated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "slides": self.slides,
        }
        return (json.dumps(payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")

    @classmethod
    def load(cls, path: str) -> "OnixSlidesDeck":
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            data = json.load(fh)
        return cls(
            title=str(data.get("title", os.path.basename(path))),
            theme=str(data.get("theme", "cyber")),
            slides=data.get("slides") or [],
        )

    def to_html_slideshow(self) -> str:
        th = DECK_THEMES.get(self.theme, DECK_THEMES["cyber"])
        slides_html = []
        for idx, sl in enumerate(self.slides, 1):
            bullets = "".join("<li>%s</li>" % html.escape(b) for b in sl.get("bullets", []) if str(b).strip())
            list_block = "<ul>%s</ul>" % bullets if bullets else ""
            cls_name = "slide cover" if sl.get("layout") == "cover" else "slide"
            slides_html.append(
                "<section class='%s' data-idx='%d'>"
                "<h1>%s</h1><p class='sub'>%s</p>%s"
                "<div class='foot'>%s &nbsp;|&nbsp; Slide %d / %d</div>"
                "</section>"
                % (
                    cls_name,
                    idx - 1,
                    html.escape(sl.get("title", "")),
                    html.escape(sl.get("subtitle", "")),
                    list_block,
                    html.escape(self.title),
                    idx,
                    len(self.slides),
                )
            )
        return (
            "<!DOCTYPE html><html lang='pt-BR'><head><meta charset='utf-8'>"
            "<title>%s</title><style>"
            "*{box-sizing:border-box;margin:0;padding:0;}"
            "body{font-family:'Segoe UI',system-ui,sans-serif;background:%s;color:%s;height:100vh;overflow:hidden;}"
            ".slide{display:none;flex-direction:column;justify-content:center;padding:8vh 10vw;height:100vh;}"
            ".slide.active{display:flex;}"
            ".slide.cover{text-align:center;align-items:center;}"
            "h1{font-size:3.1rem;color:%s;margin-bottom:18px;}"
            ".sub{font-size:1.45rem;color:%s;margin-bottom:28px;}"
            "ul{font-size:1.35rem;line-height:1.8;margin-left:28px;}"
            ".foot{position:fixed;bottom:18px;right:28px;font-size:0.9rem;color:%s;font-family:Consolas,monospace;}"
            ".nav{position:fixed;bottom:16px;left:28px;display:flex;gap:8px;}"
            "button{background:%s;color:%s;border:none;padding:8px 14px;border-radius:6px;font-weight:700;cursor:pointer;}"
            "</style></head><body>%s"
            "<div class='nav'><button onclick='go(-1)'>Anterior</button><button onclick='go(1)'>Proximo</button></div>"
            "<script>"
            "const s=[...document.querySelectorAll('.slide')];let i=0;"
            "function show(n){i=(n+s.length)%%s.length;s.forEach((el,k)=>el.classList.toggle('active',k===i));}"
            "function go(d){show(i+d);}"
            "document.addEventListener('keydown',e=>{if(e.key==='ArrowRight'||e.key===' ')go(1);if(e.key==='ArrowLeft')go(-1);});"
            "show(0);"
            "</script></body></html>"
        ) % (
            html.escape(self.title),
            th["bg"],
            th["fg"],
            th["accent"],
            th["muted"],
            th["muted"],
            th["accent"],
            th["bg"],
            "".join(slides_html),
        )
