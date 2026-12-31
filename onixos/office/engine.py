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
import xml.etree.ElementTree as ET
from datetime import datetime
from xml.sax.saxutils import escape as _raw_xml_escape

from onixos.security.vault import decrypt_secret, encrypt_secret

_XML_ILLEGAL_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def xml_escape(text) -> str:
    """Escapa texto para XML 1.0 removendo caracteres de controle ilegais (evita ParseError em DOCX/XLSX/PPTX)."""
    cleaned = _XML_ILLEGAL_CTRL_RE.sub("", str(text if text is not None else ""))
    return _raw_xml_escape(cleaned)

CELL_REF_RE = re.compile(r"\b([A-Za-z]{1,2})([1-9]\d{0,2})\b(?!\s*\()")
RANGE_RE = re.compile(r"\b([A-Za-z]{1,2})([1-9]\d{0,2})\s*:\s*([A-Za-z]{1,2})([1-9]\d{0,2})\b")
SHEET_RANGE_RE = re.compile(
    r"(?:'([^']+)'|([A-Za-z_][A-Za-z0-9_]*))!([A-Za-z]{1,2})([1-9]\d{0,2})\s*:\s*([A-Za-z]{1,2})([1-9]\d{0,2})\b"
)
SHEET_CELL_RE = re.compile(
    r"(?:'([^']+)'|([A-Za-z_][A-Za-z0-9_]*))!([A-Za-z]{1,2})([1-9]\d{0,2})\b"
)


def _is_formula_error(val) -> bool:
    return isinstance(val, str) and val.startswith("#") and (val.endswith("!") or val == "#N/D")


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
        low = path.lower()
        if low.endswith(".docx"):
            return import_docx(path)
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            raw = fh.read()
        if low.endswith(".onixdoc"):
            data = json.loads(raw)
            return cls(
                title=str(data.get("title", os.path.basename(path))),
                body=str(data.get("body", "")),
                author=str(data.get("author", "Onix OS")),
                styles=data.get("styles") or {},
            )
        return cls(title=os.path.splitext(os.path.basename(path))[0], body=raw)

    def save_encrypted(self, out_path: str, passphrase: str) -> int:
        blob = encrypt_secret(self.to_json_bytes().decode("utf-8"), passphrase)
        payload = {"format": "onixdoc-enc/1.0", "title": self.title, "vault": blob}
        return atomic_write_bytes(out_path, (json.dumps(payload, indent=2) + "\n").encode("utf-8"))

    @classmethod
    def load_encrypted(cls, path: str, passphrase: str) -> "OnixWriterDoc":
        with open(path, "r", encoding="utf-8") as fh:
            wrapper = json.load(fh)
        raw_json = decrypt_secret(wrapper["vault"], passphrase)
        data = json.loads(raw_json)
        return cls(
            title=str(data.get("title", os.path.basename(path))),
            body=str(data.get("body", "")),
            author=str(data.get("author", "Onix OS")),
            styles=data.get("styles") or {},
        )

    def table_of_contents(self) -> list:
        """Extrai sumario estruturado (TOC) a partir dos cabecalhos Markdown (#, ##, ###)."""
        toc = []
        in_code = False
        for raw_ln in self.body.splitlines():
            ln = raw_ln.strip()
            if ln.startswith("```"):
                in_code = not in_code
                continue
            if in_code:
                continue
            for lvl, pref in ((1, "# "), (2, "## "), (3, "### ")):
                if ln.startswith(pref):
                    txt = ln[len(pref) :].strip()
                    slug = re.sub(r"[^a-z0-9]+", "-", txt.lower()).strip("-") or ("sec-%d" % (len(toc) + 1))
                    toc.append({"level": lvl, "title": txt, "anchor": slug})
                    break
        return toc

    def sign_ed25519(self, private_key_hex: str) -> dict:
        """Assina o documento inteiro (titulo + corpo + SHA-256) com Ed25519."""
        from onixos.security.ed25519 import sign_manifest

        payload = {
            "schema": "onixdoc-signed/1.0",
            "title": self.title,
            "author": self.author,
            "sha256": self.sha256(),
            "signed_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "body": self.body,
        }
        return sign_manifest(payload, private_key_hex)

    @staticmethod
    def verify_signed(envelope: dict, expected_public_key_hex: str = "") -> tuple:
        from onixos.security.ed25519 import verify_manifest

        ok, msg = verify_manifest(envelope, expected_public_key_hex=expected_public_key_hex)
        if not ok:
            return False, msg
        p = envelope.get("payload") or {}
        calc = hashlib.sha256(str(p.get("body", "")).encode("utf-8")).hexdigest()
        if calc != p.get("sha256"):
            return False, "SHA-256 do corpo diverge do manifesto assinado"
        return True, msg

    def to_html(self) -> str:
        blocks = []
        in_list = False
        in_code = False
        code_buf = []
        table_buf = []

        def _flush_table():
            if not table_buf:
                return
            rows_html = []
            for r_i, r_cells in enumerate(table_buf):
                if r_i == 1 and all(re.fullmatch(r"[-:\s]+", c) for c in r_cells):
                    continue
                tag = "th" if r_i == 0 else "td"
                rows_html.append("<tr>" + "".join("<%s>%s</%s>" % (tag, html.escape(c.strip()), tag) for c in r_cells) + "</tr>")
            blocks.append("<table>%s</table>" % "".join(rows_html))
            table_buf.clear()

        for raw_ln in self.body.splitlines():
            ln = raw_ln.strip()
            if ln.startswith("```"):
                _flush_table()
                if in_list:
                    blocks.append("</ul>")
                    in_list = False
                if in_code:
                    blocks.append("<pre><code>%s</code></pre>" % html.escape("\n".join(code_buf)))
                    code_buf.clear()
                    in_code = False
                else:
                    in_code = True
                continue
            if in_code:
                code_buf.append(raw_ln)
                continue
            if ln.startswith("|") and ln.endswith("|") and len(ln) >= 3:
                if in_list:
                    blocks.append("</ul>")
                    in_list = False
                table_buf.append([c for c in ln.strip("|").split("|")])
                continue
            _flush_table()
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
        _flush_table()
        if in_code and code_buf:
            blocks.append("<pre><code>%s</code></pre>" % html.escape("\n".join(code_buf)))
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
            "pre{background:#0f172a;color:#e2e8f0;padding:14px;border-radius:8px;overflow:auto;}"
            "pre code{background:transparent;padding:0;color:inherit;}"
            "table{width:100%%;border-collapse:collapse;margin:14px 0;}th,td{border:1px solid #cbd5e1;padding:7px 10px;text-align:left;}th{background:#f1f5f9;}"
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


MAX_OOXML_ENTRIES = 200
MAX_OOXML_UNCOMPRESSED_BYTES = 20 * 1024 * 1024
MAX_OOXML_MEMBER_BYTES = 8 * 1024 * 1024


def _validate_ooxml_zip(zf: zipfile.ZipFile) -> None:
    """Protecao Anti-ZipBomb e Anti-ZipSlip antes de ler qualquer arquivo OOXML."""
    infos = zf.infolist()
    if len(infos) > MAX_OOXML_ENTRIES:
        raise ValueError("OOXML rejeitado: excesso de entradas ZIP (%d > %d)" % (len(infos), MAX_OOXML_ENTRIES))
    total_size = 0
    for info in infos:
        norm = info.filename.replace("\\", "/")
        if norm.startswith("/") or ".." in norm.split("/"):
            raise ValueError("OOXML rejeitado: caminho malicioso no ZIP (%s)" % info.filename)
        if info.file_size > MAX_OOXML_MEMBER_BYTES:
            raise ValueError("OOXML rejeitado: membro excede limite de seguranca (%d bytes)" % info.file_size)
        total_size += info.file_size
        if total_size > MAX_OOXML_UNCOMPRESSED_BYTES:
            raise ValueError("OOXML rejeitado: possivel Zip Bomb (> %d bytes descomprimidos)" % MAX_OOXML_UNCOMPRESSED_BYTES)


def _safe_read_xml(zf: zipfile.ZipFile, member: str):
    """Le membro XML validando tamanho real e bloqueando declaracoes DOCTYPE/ENTITY (anti-XXE)."""
    raw = zf.read(member)
    if len(raw) > MAX_OOXML_MEMBER_BYTES:
        raise ValueError("OOXML rejeitado: XML excede limite de seguranca (%d bytes)" % len(raw))
    head = raw[:4096].upper()
    if b"<!DOCTYPE" in head or b"<!ENTITY" in head:
        raise ValueError("OOXML rejeitado: declaracao DOCTYPE/ENTITY bloqueada (protecao anti-XXE)")
    return ET.fromstring(raw)


def import_docx(path: str) -> OnixWriterDoc:
    """Importa arquivo .docx OpenXML real para OnixWriterDoc (com protecao anti-ZipBomb/XXE)."""
    w_ns = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
    lines = []
    with zipfile.ZipFile(path, "r") as zf:
        _validate_ooxml_zip(zf)
        root = _safe_read_xml(zf, "word/document.xml")
    for p_el in root.iter(w_ns + "p"):
        texts = [t.text or "" for t in p_el.iter(w_ns + "t")]
        line = "".join(texts).rstrip()
        pstyle = ""
        ppr = p_el.find(w_ns + "pPr")
        if ppr is not None:
            st = ppr.find(w_ns + "pStyle")
            if st is not None:
                pstyle = str(st.attrib.get(w_ns + "val", "")).lower()
        if line:
            if "heading1" in pstyle or pstyle == "title":
                lines.append("# " + line)
            elif "heading2" in pstyle:
                lines.append("## " + line)
            elif "heading3" in pstyle:
                lines.append("### " + line)
            else:
                lines.append(line)
        else:
            lines.append("")
    return OnixWriterDoc(
        title=os.path.splitext(os.path.basename(path))[0],
        body="\n".join(lines).strip() + "\n",
    )


def _pdf_escape(text: str) -> str:
    clean = str(text or "").encode("latin-1", errors="replace").decode("latin-1")
    return clean.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def export_pdf_lines(title: str, lines: list, out_path: str, footer_seal: str = "") -> int:
    """Gera documento PDF 1.4 multipagina valido (100% Python stdlib, Helvetica + Courier)."""
    max_lines_per_page = 46
    wrapped = []
    for raw_ln in (lines or [""]):
        s = str(raw_ln)
        if not s:
            wrapped.append("")
            continue
        while len(s) > 92:
            wrapped.append(s[:92])
            s = s[92:]
        wrapped.append(s)
    if not wrapped:
        wrapped = [""]

    pages_chunks = [wrapped[i:i + max_lines_per_page] for i in range(0, len(wrapped), max_lines_per_page)]
    total_pages = len(pages_chunks)

    objects = []
    objects.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
    objects.append(None)
    objects.append(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n")
    objects.append(b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n")

    page_ids = []
    next_id = 5
    for p_idx, chunk in enumerate(pages_chunks, 1):
        content_id = next_id
        page_id = next_id + 1
        next_id += 2
        page_ids.append(page_id)

        ops = [
            "0.04 0.08 0.16 rg 0 792 612 50 re f",
            "0.22 0.74 0.97 rg 0 790 612 2 re f",
            "BT /F1 14 Tf 1 1 1 rg 36 812 Td (%s) Tj ET" % _pdf_escape(title[:70]),
            "BT /F2 8 Tf 0.7 0.8 0.9 rg 475 812 Td (Pagina %d / %d) Tj ET" % (p_idx, total_pages),
        ]
        y_pos = 762
        for ln in chunk:
            if ln.startswith("# "):
                ops.append("BT /F1 12 Tf 0.06 0.14 0.28 rg 36 %d Td (%s) Tj ET" % (y_pos, _pdf_escape(ln[2:])))
                y_pos -= 18
            elif ln.startswith("## "):
                ops.append("BT /F1 10 Tf 0.05 0.35 0.55 rg 36 %d Td (%s) Tj ET" % (y_pos, _pdf_escape(ln[3:])))
                y_pos -= 16
            else:
                ops.append("BT /F2 9 Tf 0.1 0.12 0.16 rg 36 %d Td (%s) Tj ET" % (y_pos, _pdf_escape(ln)))
                y_pos -= 15

        seal_txt = footer_seal or ("Onix Office PDF | Gerado UTC %s" % time.strftime("%Y-%m-%d %H:%M", time.gmtime()))
        ops.append("0.85 0.88 0.92 rg 36 34 540 1 re f")
        ops.append("BT /F2 7 Tf 0.4 0.45 0.52 rg 36 20 Td (%s) Tj ET" % _pdf_escape(seal_txt[:96]))

        stream_bytes = ("\n".join(ops) + "\n").encode("latin-1", errors="replace")
        objects.append(
            ("%d 0 obj\n<< /Length %d >>\nstream\n" % (content_id, len(stream_bytes))).encode("ascii")
            + stream_bytes
            + b"endstream\nendobj\n"
        )
        objects.append(
            (
                "%d 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 842] "
                "/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents %d 0 R >>\nendobj\n"
                % (page_id, content_id)
            ).encode("ascii")
        )

    kids = " ".join("%d 0 R" % pid for pid in page_ids)
    objects[1] = ("2 0 obj\n<< /Type /Pages /Kids [%s] /Count %d >>\nendobj\n" % (kids, len(page_ids))).encode("ascii")

    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(("xref\n0 %d\n" % (len(objects) + 1)).encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(("%010d 00000 n \n" % off).encode("ascii"))
    out.extend(
        (
            "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n"
            % (len(objects) + 1, xref_pos)
        ).encode("ascii")
    )
    return atomic_write_bytes(out_path, bytes(out))


def export_doc_pdf(doc: OnixWriterDoc, out_path: str) -> int:
    return export_pdf_lines(
        doc.title,
        doc.body.splitlines(),
        out_path,
        footer_seal="Onix Office Writer PDF | SHA-256: %s" % doc.sha256()[:20],
    )


def doc_to_typst(doc: OnixWriterDoc) -> str:
    """Converte OnixWriterDoc para codigo-fonte Typst (.typ) limpo e compilavel."""
    lines = [
        '#set page(paper: "a4", margin: 2cm)',
        '#set text(font: "New Computer Modern", size: 11pt)',
        '#set heading(numbering: "1.1")',
        "// Gerado pelo Onix Office Writer | SHA-256: %s" % doc.sha256()[:16],
        "",
    ]
    in_code = False
    for raw_ln in doc.body.splitlines():
        ln = raw_ln.rstrip()
        if ln.strip().startswith("```"):
            lines.append(ln.strip())
            in_code = not in_code
            continue
        if in_code:
            lines.append(ln)
            continue
        if ln.startswith("### "):
            lines.append("=== " + ln[4:])
        elif ln.startswith("## "):
            lines.append("== " + ln[3:])
        elif ln.startswith("# "):
            lines.append("= " + ln[2:])
        elif ln.startswith(("- ", "* ")):
            lines.append("- " + ln[2:])
        else:
            conv = re.sub(r"\*\*(.+?)\*\*", r"*\1*", ln)
            lines.append(conv)
    return "\n".join(lines) + "\n"


def export_typst(doc: OnixWriterDoc, out_path: str, compile_pdf: bool = False) -> dict:
    """Exporta documento para Typst (.typ) e opcionalmente compila PDF se `typst` estiver no PATH."""
    import shutil
    import subprocess

    target = os.path.abspath(os.path.expanduser(str(out_path)))
    if not target.lower().endswith(".typ"):
        target += ".typ"
    src = doc_to_typst(doc)
    size_bytes = atomic_write_bytes(target, src.encode("utf-8"))
    pdf_path = ""
    if compile_pdf and shutil.which("typst"):
        cand_pdf = os.path.splitext(target)[0] + ".pdf"
        proc = subprocess.run(["typst", "compile", target, cand_pdf], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        if proc.returncode == 0 and os.path.isfile(cand_pdf):
            pdf_path = cand_pdf
    return {"path": target, "size_bytes": size_bytes, "pdf_path": pdf_path, "typst_bin": bool(shutil.which("typst"))}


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
    """Avaliador seguro de formulas de planilha (AST restrita + Multi-Abas + DAG)."""

    def __init__(self, cells: dict, sheets: dict = None, active_sheet: str = ""):
        self.cells = {k.upper(): str(v) for k, v in (cells or {}).items()}
        self.sheets = {
            str(sn): {k.upper(): str(v) for k, v in (sc or {}).items()}
            for sn, sc in (sheets or {}).items()
        }
        self.active_sheet = str(active_sheet or "")
        self._cache = {}
        self._sheet_engines = {}

    def _get_sheet_engine(self, sheet_name: str):
        sn = str(sheet_name or "").strip()
        if not sn or sn == self.active_sheet:
            return self
        target_name = None
        for k in self.sheets:
            if k == sn or k.lower() == sn.lower():
                target_name = k
                break
        if target_name is None:
            return None
        eng = self._sheet_engines.get(target_name)
        if eng is None:
            eng = FormulaEngine(self.sheets[target_name], sheets=self.sheets, active_sheet=target_name)
            eng._sheet_engines = self._sheet_engines
            if self.active_sheet:
                self._sheet_engines[self.active_sheet] = self
            self._sheet_engines[target_name] = eng
        return eng

    def dependency_graph(self) -> dict:
        """Retorna grafo DAG de dependencias entre celulas desta aba."""
        dag = {}
        for ref, raw in self.cells.items():
            if not raw.startswith("="):
                continue
            deps = set()
            tokens = re.split(r'("[^"]*"|\'[^\']*\')', raw[1:])
            for i in range(0, len(tokens), 2):
                seg = tokens[i]
                for m in RANGE_RE.finditer(seg):
                    ci1, ci2 = sorted((col_to_index(m.group(1)), col_to_index(m.group(3))))
                    ri1, ri2 = sorted((int(m.group(2)), int(m.group(4))))
                    if (ri2 - ri1 + 1) * (ci2 - ci1 + 1) <= 200:
                        for r in range(ri1, ri2 + 1):
                            for c in range(ci1, ci2 + 1):
                                deps.add("%s%d" % (index_to_col(c), r))
                for m in CELL_REF_RE.finditer(seg):
                    deps.add("%s%s" % (m.group(1).upper(), m.group(2)))
            dag[ref] = sorted(deps)
        return dag

    def expand_range(self, c1: str, r1: int, c2: str, r2: int, visiting: set) -> RangeMatrix:
        ci1, ci2 = sorted((col_to_index(c1), col_to_index(c2)))
        ri1, ri2 = sorted((int(r1), int(r2)))
        if (ri2 - ri1 + 1) * (ci2 - ci1 + 1) > 10000:
            raise ValueError("intervalo excede o limite seguro (10000 celulas)")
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
        visit_key = (self.active_sheet, key)
        if visit_key in visiting:
            return "#CIRC!"
        raw = self.cells.get(key, "")
        if not raw:
            return ""
        if not raw.startswith("="):
            num = _to_number(raw)
            val = num if num is not None else raw
            self._cache[key] = val
            return val
        visiting.add(visit_key)
        try:
            val = self.evaluate_formula(raw, visiting)
        finally:
            visiting.discard(visit_key)
        self._cache[key] = val
        return val

    def evaluate_formula(self, formula: str, visiting: set = None):
        visiting = set() if visiting is None else visiting
        raw_expr = (formula or "").strip()
        if not raw_expr:
            return ""
        # Protecao anti-DDE / CSV Formula Injection (bloqueia CMD|, MSEXCEL|, WEBSERVICE, IMPORTXML, HYPERLINK externo)
        if re.search(r"(?i)(?:cmd|msexcel|powershell|mshta)\s*\||\b(?:WEBSERVICE|IMPORTXML)\s*\(|\bHYPERLINK\s*\(\s*[\"']https?://", raw_expr):
            return "#BLOQUEADO!"
        expr = raw_expr
        if expr.startswith("="):
            expr = expr[1:].strip()
        if not expr:
            return ""

        # Separa literais de string ANTES de normalizar operadores, separador ';' (PT-BR), intervalos e referencias
        tokens = re.split(r'("[^"]*")', expr)
        for i in range(0, len(tokens), 2):
            seg = tokens[i]
            seg = seg.replace("<>", "!=").replace("^", "**").replace(";", ",")
            seg = re.sub(r"(?<![<>=!])=(?!=)", "==", seg)
            seg = SHEET_RANGE_RE.sub(
                lambda m: '__SRANGE("%s","%s",%s,"%s",%s)' % (
                    (m.group(1) or m.group(2)).replace('"', ""),
                    m.group(3), m.group(4), m.group(5), m.group(6),
                ),
                seg,
            )
            seg = SHEET_CELL_RE.sub(
                lambda m: '__SCELL("%s","%s%s")' % (
                    (m.group(1) or m.group(2)).replace('"', ""),
                    m.group(3).upper(), m.group(4),
                ),
                seg,
            )
            # Preserva literais (inclusive os recem-criados em __SCELL/__SRANGE) ao substituir celulas locais
            sub_toks = re.split(r'("[^"]*"|\'[^\']*\')', seg)
            for j in range(0, len(sub_toks), 2):
                s2 = sub_toks[j]
                s2 = RANGE_RE.sub(
                    lambda m: '__RANGE("%s",%s,"%s",%s)' % (m.group(1), m.group(2), m.group(3), m.group(4)),
                    s2,
                )
                s2 = CELL_REF_RE.sub(
                    lambda m: '__CELL("%s%s")' % (m.group(1).upper(), m.group(2)),
                    s2,
                )
                sub_toks[j] = s2
            tokens[i] = "".join(sub_toks)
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
        if fn in ("SUMIFS", "SOMASES"):
            if len(args) < 3 or (len(args) - 1) % 2 != 0:
                return 0
            sum_vals = _flatten_all([args[0]])
            pairs = [(_flatten_all([args[i]]), args[i + 1]) for i in range(1, len(args), 2)]
            total = 0.0
            for idx, sv in enumerate(sum_vals):
                if all(idx < len(cr) and _match_criteria(cr[idx], c) for cr, c in pairs):
                    n = _to_number(sv)
                    if n is not None:
                        total += n
            return total
        if fn in ("COUNTIF", "CONTSE"):
            if len(args) < 2:
                return 0
            return sum(1 for v in _flatten_all([args[0]]) if _match_criteria(v, args[1]))
        if fn in ("COUNTIFS", "CONTSES"):
            if len(args) < 2 or len(args) % 2 != 0:
                return 0
            pairs = [(_flatten_all([args[i]]), args[i + 1]) for i in range(0, len(args), 2)]
            n_items = len(pairs[0][0]) if pairs else 0
            return sum(
                1
                for idx in range(n_items)
                if all(idx < len(cr) and _match_criteria(cr[idx], c) for cr, c in pairs)
            )
        if fn in ("IFS", "SECONJUNTO"):
            for i in range(0, len(args) - 1, 2):
                if bool(args[i]):
                    return args[i + 1]
            return "#N/D"
        if fn in ("INDEX", "INDICE"):
            if len(args) < 2:
                return "#REF!"
            raw_r = _to_number(args[1])
            raw_c = _to_number(args[2]) if len(args) > 2 else 1.0
            if raw_r is None or raw_c is None:
                return "#VALUE!"
            r_idx = int(raw_r) - 1
            c_idx = int(raw_c) - 1
            if r_idx < 0 or c_idx < 0:
                return "#REF!"
            if isinstance(args[0], RangeMatrix):
                rows = args[0].rows
                if 0 <= r_idx < len(rows) and 0 <= c_idx < len(rows[r_idx]):
                    return rows[r_idx][c_idx]
                return "#REF!"
            flat = _flatten_all([args[0]])
            return flat[r_idx] if 0 <= r_idx < len(flat) else "#REF!"
        if fn in ("MATCH", "CORRESP"):
            if len(args) < 2:
                return "#N/D"
            needle = args[0]
            vals = _flatten_all([args[1]])
            for idx, v in enumerate(vals, 1):
                if _values_equal(v, needle):
                    return idx
            return "#N/D"
        if fn in ("UNIQUE", "UNICO"):
            seen = []
            for v in _flatten_all(args):
                s = str(v).strip()
                if s and not any(_values_equal(v, x) for x in seen):
                    seen.append(v)
            return ", ".join(str(int(x)) if isinstance(x, float) and x.is_integer() else str(x) for x in seen)
        if fn in ("DAYS", "DIAS"):
            if len(args) < 2:
                return 0
            def _parse_dt(s):
                s = str(s).strip()
                for fmt in ("%Y-%m-%d", "%d/%m/%Y"):
                    try:
                        return datetime.strptime(s, fmt)
                    except ValueError:
                        continue
                raise ValueError("data invalida")
            return (_parse_dt(args[0]) - _parse_dt(args[1])).days
        if fn in ("TEXT", "TEXTO"):
            if not args:
                return ""
            num = _to_number(args[0])
            fmt = str(args[1]) if len(args) > 1 else "0"
            if num is None:
                return str(args[0])
            if "%" in fmt:
                return "%.1f%%" % (num * 100.0)
            if "R$" in fmt:
                return "R$ %.2f" % num
            if "." in fmt:
                dec = len(fmt.split(".", 1)[1])
                return ("%." + str(dec) + "f") % num
            return "%.0f" % num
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
            raw_col = _to_number(args[2])
            if raw_col is None or int(raw_col) < 1:
                return "#VALUE!"
            col_i = int(raw_col) - 1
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
            if abs(b) > 1000:
                return "#NUM!"
            return a ** b
        if fn in ("NPV", "VPL"):
            if len(args) < 2:
                return "#VALUE!"
            rate = _to_number(args[0])
            if rate is None or rate <= -1.0:
                return "#NUM!"
            cfs = _flatten_nums(args[1:])
            return sum(cf / ((1.0 + rate) ** (idx + 1)) for idx, cf in enumerate(cfs))
        if fn in ("FV", "VF"):
            if len(args) < 3:
                return "#VALUE!"
            rate = _to_number(args[0]) or 0.0
            nper = _to_number(args[1]) or 0.0
            if abs(nper) > 10000:
                return "#NUM!"
            pmt = _to_number(args[2]) or 0.0
            pv = _to_number(args[3]) or 0.0 if len(args) > 3 else 0.0
            if abs(rate) < 1e-12:
                return -(pv + pmt * nper)
            f = (1.0 + rate) ** nper
            return -(pv * f + pmt * (f - 1.0) / rate)
        if fn in ("PV", "VP"):
            if len(args) < 3:
                return "#VALUE!"
            rate = _to_number(args[0]) or 0.0
            nper = _to_number(args[1]) or 0.0
            if abs(nper) > 10000:
                return "#NUM!"
            pmt = _to_number(args[2]) or 0.0
            fv = _to_number(args[3]) or 0.0 if len(args) > 3 else 0.0
            if abs(rate) < 1e-12:
                return -(fv + pmt * nper)
            f = (1.0 + rate) ** nper
            return -(fv + pmt * (f - 1.0) / rate) / f
        if fn in ("PMT", "PGTO"):
            if len(args) < 3:
                return "#VALUE!"
            rate = _to_number(args[0]) or 0.0
            nper = _to_number(args[1]) or 0.0
            pv = _to_number(args[2]) or 0.0
            fv = _to_number(args[3]) or 0.0 if len(args) > 3 else 0.0
            if nper == 0:
                return "#DIV/0!"
            if abs(nper) > 10000:
                return "#NUM!"
            if abs(rate) < 1e-12:
                return -(pv + fv) / nper
            f = (1.0 + rate) ** nper
            return -(pv * f + fv) * rate / (f - 1.0)
        if fn == "CAGR":
            if len(args) < 3:
                return "#VALUE!"
            v0 = _to_number(args[0]) or 0.0
            v1 = _to_number(args[1]) or 0.0
            n = _to_number(args[2]) or 0.0
            if v0 <= 0 or v1 <= 0 or n <= 0:
                return "#NUM!"
            return (v1 / v0) ** (1.0 / n) - 1.0
        if fn in ("IRR", "TIR"):
            cfs = _flatten_nums(args)
            if len(cfs) < 2 or not (any(x < 0 for x in cfs) and any(x > 0 for x in cfs)):
                return "#NUM!"
            rate = 0.1
            for _ in range(100):
                npv_v = sum(cf / ((1.0 + rate) ** t) for t, cf in enumerate(cfs))
                d_npv = sum(-t * cf / ((1.0 + rate) ** (t + 1)) for t, cf in enumerate(cfs) if t > 0)
                if abs(d_npv) < 1e-12:
                    break
                nxt = rate - npv_v / d_npv
                if nxt <= -0.9999:
                    nxt = -0.5
                if abs(nxt - rate) < 1e-9:
                    rate = nxt
                    break
                rate = nxt
            return round(rate, 6)
        if fn in ("STDEVP", "DESVPADP"):
            nums = _flatten_nums(args)
            if not nums:
                return 0
            mean = sum(nums) / len(nums)
            return math.sqrt(sum((x - mean) ** 2 for x in nums) / len(nums))
        if fn == "CORREL":
            if len(args) < 2:
                return "#VALUE!"
            xs = _flatten_nums([args[0]])
            ys = _flatten_nums([args[1]])
            n = min(len(xs), len(ys))
            if n < 2:
                return "#DIV/0!"
            xs, ys = xs[:n], ys[:n]
            mx, my = sum(xs) / n, sum(ys) / n
            num = sum((a - mx) * (b - my) for a, b in zip(xs, ys))
            den = math.sqrt(sum((a - mx) ** 2 for a in xs) * sum((b - my) ** 2 for b in ys))
            return (num / den) if den > 1e-12 else "#DIV/0!"
        if fn in ("FILTER", "FILTRAR"):
            if len(args) < 2:
                return ""
            vals = _flatten_all([args[0]])
            crit = args[1]
            def _fmt_cell(v):
                return str(int(v)) if isinstance(v, float) and v.is_integer() else str(v)
            matched = [_fmt_cell(v) for v in vals if _match_criteria(v, crit)]
            return ", ".join(matched) if matched else (str(args[2]) if len(args) > 2 else "#N/D")
        if fn in ("SORT", "ORDENAR"):
            vals = [v for v in _flatten_all([args[0]]) if str(v).strip() != ""] if args else []
            desc = bool(_to_number(args[1]) == -1) if len(args) > 1 else False
            def _skey(v):
                nv = _to_number(v)
                return (0, nv, "") if nv is not None else (1, 0.0, str(v).lower())
            def _fmt_cell2(v):
                return str(int(v)) if isinstance(v, float) and v.is_integer() else str(v)
            return ", ".join(_fmt_cell2(v) for v in sorted(vals, key=_skey, reverse=desc))
        if fn == "SPARKLINE":
            nums = _flatten_nums(args)
            if not nums:
                return ""
            lo, hi = min(nums), max(nums)
            span = (hi - lo) or 1.0
            chars = "._-=+*#@"
            return "".join(chars[min(len(chars) - 1, int(((x - lo) / span) * (len(chars) - 1)))] for x in nums)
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
            raw_n = _to_number(args[1]) if len(args) > 1 else 1.0
            n = int(raw_n) if raw_n is not None else 1
            return s[:max(0, n)]
        if fn in ("RIGHT", "DIREITA"):
            s = str(args[0]) if args else ""
            raw_n = _to_number(args[1]) if len(args) > 1 else 1.0
            n = int(raw_n) if raw_n is not None else 1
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
            raw_v = self._eval_node(node.operand, visiting)
            if _is_formula_error(raw_v):
                return raw_v
            val = _to_number(raw_v) or 0.0
            if isinstance(node.op, ast.UAdd):
                return +val
            if isinstance(node.op, ast.USub):
                return -val
            raise ValueError("operador unario nao permitido")
        if isinstance(node, ast.BinOp):
            left = self._eval_node(node.left, visiting)
            if _is_formula_error(left):
                return left
            right = self._eval_node(node.right, visiting)
            if _is_formula_error(right):
                return right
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
                if abs(rn) > 1000:
                    return "#NUM!"
                return ln ** rn
            raise ValueError("operador binario nao permitido")
        if isinstance(node, ast.Compare):
            left = self._eval_node(node.left, visiting)
            if _is_formula_error(left):
                return left
            for op, comp in zip(node.ops, node.comparators):
                right = self._eval_node(comp, visiting)
                if _is_formula_error(right):
                    return right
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
                if _is_formula_error(val):
                    return val
                return 0 if val == "" else val
            if fname == "__SCELL":
                sname = str(self._eval_node(node.args[0], visiting))
                ref = str(self._eval_node(node.args[1], visiting))
                eng = self._get_sheet_engine(sname)
                if eng is None:
                    return "#REF!"
                val = eng.evaluate_cell(ref, visiting)
                if _is_formula_error(val):
                    return val
                return 0 if val == "" else val
            if fname == "__RANGE":
                c1 = self._eval_node(node.args[0], visiting)
                r1 = self._eval_node(node.args[1], visiting)
                c2 = self._eval_node(node.args[2], visiting)
                r2 = self._eval_node(node.args[3], visiting)
                return self.expand_range(str(c1), int(r1), str(c2), int(r2), visiting)
            if fname == "__SRANGE":
                sname = str(self._eval_node(node.args[0], visiting))
                c1 = self._eval_node(node.args[1], visiting)
                r1 = self._eval_node(node.args[2], visiting)
                c2 = self._eval_node(node.args[3], visiting)
                r2 = self._eval_node(node.args[4], visiting)
                eng = self._get_sheet_engine(sname)
                if eng is None:
                    return "#REF!"
                return eng.expand_range(str(c1), int(r1), str(c2), int(r2), visiting)
            fup = fname.upper()
            if fup in ("IFERROR", "SEERRO"):
                if not node.args:
                    return ""
                try:
                    val = self._eval_node(node.args[0], visiting)
                    if isinstance(val, str) and val.startswith("#"):
                        return self._eval_node(node.args[1], visiting) if len(node.args) > 1 else ""
                    return val
                except Exception:
                    return self._eval_node(node.args[1], visiting) if len(node.args) > 1 else ""
            if fup in ("IF", "SE"):
                if not node.args:
                    return ""
                cond_val = self._eval_node(node.args[0], visiting)
                if _is_formula_error(cond_val):
                    return cond_val
                if bool(cond_val):
                    return self._eval_node(node.args[1], visiting) if len(node.args) > 1 else True
                return self._eval_node(node.args[2], visiting) if len(node.args) > 2 else ""
            if fup in ("IFS", "SECONJUNTO"):
                for i in range(0, len(node.args) - 1, 2):
                    cond_val = self._eval_node(node.args[i], visiting)
                    if _is_formula_error(cond_val):
                        return cond_val
                    if bool(cond_val):
                        return self._eval_node(node.args[i + 1], visiting)
                return "#N/D"
            eval_args = [self._eval_node(a, visiting) for a in node.args]
            return self._call_func(fname, eval_args)
        raise ValueError("expressao nao suportada")


class OnixCalcSheet:
    def __init__(
        self,
        title: str = "Nova Planilha",
        cells: dict = None,
        rows: int = 100,
        cols: int = 26,
        sheets: dict = None,
        active_sheet: str = "Planilha1",
        formats: dict = None,
    ):
        self.title = title
        self.rows = rows
        self.cols = cols
        if sheets and isinstance(sheets, dict):
            self.sheets = {
                str(sn): {k.upper(): str(v) for k, v in (sc or {}).items() if str(v) != ""}
                for sn, sc in sheets.items()
            }
            self.active_sheet = active_sheet if active_sheet in self.sheets else next(iter(self.sheets))
        else:
            self.active_sheet = str(active_sheet or "Planilha1")
            self.sheets = {
                self.active_sheet: {k.upper(): str(v) for k, v in (cells or {}).items() if str(v) != ""}
            }
        self.formats = dict(formats or {})
        self._undo_stack = []
        self._redo_stack = []

    @property
    def cells(self) -> dict:
        return self.sheets[self.active_sheet]

    @cells.setter
    def cells(self, value: dict) -> None:
        self.sheets[self.active_sheet] = {k.upper(): str(v) for k, v in (value or {}).items() if str(v) != ""}

    def list_sheets(self) -> list:
        return list(self.sheets.keys())

    def add_sheet(self, name: str = "") -> str:
        base = str(name or "").strip() or ("Planilha%d" % (len(self.sheets) + 1))
        cand = base
        idx = 2
        while cand in self.sheets:
            cand = "%s_%d" % (base, idx)
            idx += 1
        self.sheets[cand] = {}
        self.active_sheet = cand
        return cand

    def switch_sheet(self, name: str) -> bool:
        if name in self.sheets:
            self.active_sheet = name
            return True
        return False

    def _snapshot_state(self) -> dict:
        return {k: dict(v) for k, v in self.sheets.items()}

    def push_undo(self) -> None:
        self._undo_stack.append((self.active_sheet, self._snapshot_state()))
        if len(self._undo_stack) > 50:
            self._undo_stack.pop(0)
        self._redo_stack.clear()

    def undo(self) -> bool:
        if not self._undo_stack:
            return False
        self._redo_stack.append((self.active_sheet, self._snapshot_state()))
        self.active_sheet, self.sheets = self._undo_stack.pop()
        return True

    def redo(self) -> bool:
        if not self._redo_stack:
            return False
        self._undo_stack.append((self.active_sheet, self._snapshot_state()))
        self.active_sheet, self.sheets = self._redo_stack.pop()
        return True

    def set_format(self, ref: str, fmt: str) -> None:
        key = "%s!%s" % (self.active_sheet, ref.upper())
        if not fmt or fmt == "plain":
            self.formats.pop(key, None)
        else:
            self.formats[key] = fmt

    def format_display(self, ref: str, val) -> str:
        if val == "" or val is None:
            return ""
        key = "%s!%s" % (self.active_sheet, ref.upper())
        fmt = self.formats.get(key, "")
        num = _to_number(val)
        if num is not None and fmt:
            if fmt == "currency":
                return "R$ %.2f" % num
            if fmt == "percent":
                return "%.1f%%" % (num * 100.0 if abs(num) <= 1.0 else num)
            if fmt == "int":
                return "%.0f" % num
        return str(val)

    @classmethod
    def from_template(cls, template_name: str = "branco", title: str = "") -> "OnixCalcSheet":
        tpl = SHEET_TEMPLATES.get((template_name or "branco").strip().lower(), SHEET_TEMPLATES["branco"])
        return cls(title=title or tpl["title"], cells=dict(tpl["cells"]), active_sheet="Principal")

    def get_cell(self, ref: str, default: str = "") -> str:
        return self.cells.get(str(ref or "").upper(), default)

    def set_cell(self, ref: str, value: str, record_undo: bool = False) -> None:
        if record_undo:
            self.push_undo()
        key = ref.upper()
        val = str(value or "")
        if val == "":
            self.cells.pop(key, None)
        else:
            self.cells[key] = val

    def filter_rows(self, col_letter: str, criteria: str, start_row: int = 2) -> list:
        """Retorna lista de linhas (1-indexed) que atendem ao criterio (AutoFiltro)."""
        col_up = str(col_letter or "A").strip().upper()
        evaluated = self.evaluate_all()
        max_r = start_row
        for ref in self.cells:
            m = CELL_REF_RE.fullmatch(ref)
            if m:
                max_r = max(max_r, int(m.group(2)))
        matched = []
        for r in range(start_row, max_r + 1):
            v = evaluated.get("%s%d" % (col_up, r), "")
            if str(v).strip() != "" and _match_criteria(v, criteria):
                matched.append(r)
        return matched

    def pivot_summary(self, group_col: str = "H", value_col: str = "G", start_row: int = 2) -> list:
        """Gera tabela dinamica (Pivot) agrupando por group_col com Contagem, Soma, Media, Min e Max."""
        g_up = str(group_col or "A").strip().upper()
        v_up = str(value_col or "B").strip().upper()
        summary_tokens = {"TOTAL", "MEDIA", "MEDIA GERAL", "MEDIANA", "MAXIMO", "MINIMO"}
        evaluated = self.evaluate_all()
        max_r = start_row
        for ref in self.cells:
            m = CELL_REF_RE.fullmatch(ref)
            if m:
                max_r = max(max_r, int(m.group(2)))
        groups = {}
        for r in range(start_row, max_r + 1):
            a_txt = str(evaluated.get("A%d" % r, "")).strip().upper()
            if a_txt in summary_tokens:
                continue
            g_val = str(evaluated.get("%s%d" % (g_up, r), "")).strip()
            num = _to_number(evaluated.get("%s%d" % (v_up, r), ""))
            if g_val and num is not None:
                groups.setdefault(g_val, []).append(num)
        rows = []
        for g_name in sorted(groups):
            nums = groups[g_name]
            rows.append({
                "group": g_name,
                "count": len(nums),
                "sum": round(sum(nums), 2),
                "avg": round(sum(nums) / len(nums), 2),
                "min": round(min(nums), 2),
                "max": round(max(nums), 2),
            })
        return rows

    def evaluate_all(self) -> dict:
        eng = FormulaEngine(self.cells, sheets=self.sheets, active_sheet=self.active_sheet)
        out = {}
        for ref in self.cells:
            out[ref] = eng.evaluate_cell(ref)
        return out

    def dependency_graph(self) -> dict:
        return FormulaEngine(self.cells, sheets=self.sheets, active_sheet=self.active_sheet).dependency_graph()

    def chart_svg(self, label_col: str = "A", value_col: str = "B", kind: str = "bar", start_row: int = 2) -> str:
        """Gera grafico SVG nativo (bar/line/pie) a partir de duas colunas avaliadas da planilha."""
        evaluated = self.evaluate_all()
        l_up = str(label_col or "A").strip().upper()
        v_up = str(value_col or "B").strip().upper()
        summary_tokens = {"TOTAL", "MEDIA", "MEDIA GERAL", "MEDIANA", "MAXIMO", "MINIMO"}
        max_r = start_row
        for ref in self.cells:
            m = CELL_REF_RE.fullmatch(ref)
            if m:
                max_r = max(max_r, int(m.group(2)))
        labels, values = [], []
        for r in range(start_row, max_r + 1):
            lbl = str(evaluated.get("%s%d" % (l_up, r), "")).strip()
            if lbl.upper() in summary_tokens:
                continue
            num = _to_number(evaluated.get("%s%d" % (v_up, r), ""))
            if lbl and num is not None:
                labels.append(lbl)
                values.append(num)
        return render_svg_chart(labels, values, kind=kind, title=self.title)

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
            "format": "onixsheet/2.0",
            "title": self.title,
            "updated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "rows": self.rows,
            "cols": self.cols,
            "active_sheet": self.active_sheet,
            "sheets": {sn: dict(sorted(sc.items())) for sn, sc in self.sheets.items()},
            "cells": dict(sorted(self.cells.items())),
            "formats": dict(sorted(self.formats.items())),
        }
        return (json.dumps(payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")

    def save_encrypted(self, out_path: str, passphrase: str) -> int:
        blob = encrypt_secret(self.to_json_bytes().decode("utf-8"), passphrase)
        payload = {"format": "onixsheet-enc/1.0", "title": self.title, "vault": blob}
        return atomic_write_bytes(out_path, (json.dumps(payload, indent=2) + "\n").encode("utf-8"))

    @classmethod
    def load_encrypted(cls, path: str, passphrase: str) -> "OnixCalcSheet":
        with open(path, "r", encoding="utf-8") as fh:
            wrapper = json.load(fh)
        data = json.loads(decrypt_secret(wrapper["vault"], passphrase))
        return cls(
            title=str(data.get("title", os.path.basename(path))),
            cells=data.get("cells") or {},
            rows=int(data.get("rows", 100)),
            cols=int(data.get("cols", 26)),
            sheets=data.get("sheets"),
            active_sheet=str(data.get("active_sheet", "Planilha1")),
            formats=data.get("formats") or {},
        )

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
        low = path.lower()
        if low.endswith(".xlsx"):
            return import_xlsx(path)
        if low.endswith(".csv"):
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
            rows=int(data.get("rows", 100)),
            cols=int(data.get("cols", 26)),
            sheets=data.get("sheets"),
            active_sheet=str(data.get("active_sheet", "Planilha1")),
            formats=data.get("formats") or {},
        )


_PT_TO_EXCEL_FUNCS = (
    ("SOMASES", "SUMIFS"),
    ("SOMASE", "SUMIF"),
    ("SOMA", "SUM"),
    ("CONTSES", "COUNTIFS"),
    ("CONTSE", "COUNTIF"),
    ("CONTVAL", "COUNTA"),
    ("CONT", "COUNT"),
    ("MEDIANA", "MEDIAN"),
    ("MEDIA", "AVERAGE"),
    ("DESVPAD", "STDEV"),
    ("MINIMO", "MIN"),
    ("MAXIMO", "MAX"),
    ("SEERRO", "IFERROR"),
    ("SECONJUNTO", "_xlfn.IFS"),
    ("SE", "IF"),
    ("INDICE", "INDEX"),
    ("CORRESP", "MATCH"),
    ("PROCV", "VLOOKUP"),
    ("PROCX", "_xlfn.XLOOKUP"),
    ("XLOOKUP", "_xlfn.XLOOKUP"),
    ("CONCAT", "CONCATENATE"),
    ("UNICO", "_xlfn.UNIQUE"),
    ("DIAS", "DAYS"),
    ("TEXTO", "TEXT"),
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


def import_xlsx(path: str) -> OnixCalcSheet:
    """Importa arquivo .xlsx OpenXML real (com protecao anti-ZipBomb/XXE)."""
    ns = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
    sheets_out = {}
    with zipfile.ZipFile(path, "r") as zf:
        _validate_ooxml_zip(zf)
        names = zf.namelist()
        shared = []
        if "xl/sharedStrings.xml" in names:
            ss_root = _safe_read_xml(zf, "xl/sharedStrings.xml")
            for si in ss_root.iter(ns + "si"):
                shared.append("".join(t.text or "" for t in si.iter(ns + "t")))

        sheet_titles = []
        if "xl/workbook.xml" in names:
            wb_root = _safe_read_xml(zf, "xl/workbook.xml")
            for sh in wb_root.iter(ns + "sheet"):
                sheet_titles.append(sh.attrib.get("name", "Planilha"))

        ws_files = sorted(n for n in names if n.startswith("xl/worksheets/sheet") and n.endswith(".xml"))
        for idx, ws_name in enumerate(ws_files):
            tab_name = sheet_titles[idx] if idx < len(sheet_titles) else ("Planilha%d" % (idx + 1))
            ws_root = _safe_read_xml(zf, ws_name)
            cells = {}
            for c_el in ws_root.iter(ns + "c"):
                ref = c_el.attrib.get("r", "").upper()
                if not ref:
                    continue
                ctype = c_el.attrib.get("t", "")
                f_el = c_el.find(ns + "f")
                if f_el is not None and f_el.text:
                    ftxt = f_el.text.replace("_xlfn.", "")
                    cells[ref] = "=" + ftxt
                    continue
                if ctype == "inlineStr":
                    val = "".join(t.text or "" for t in c_el.iter(ns + "t"))
                    if val != "":
                        cells[ref] = val
                elif ctype == "s":
                    v_el = c_el.find(ns + "v")
                    if v_el is not None and (v_el.text or "").isdigit():
                        s_i = int(v_el.text)
                        if 0 <= s_i < len(shared):
                            cells[ref] = shared[s_i]
                else:
                    v_el = c_el.find(ns + "v")
                    if v_el is not None and v_el.text is not None:
                        cells[ref] = v_el.text
            sheets_out[tab_name] = cells

    if not sheets_out:
        sheets_out["Planilha1"] = {}
    first = next(iter(sheets_out))
    return OnixCalcSheet(
        title=os.path.splitext(os.path.basename(path))[0],
        sheets=sheets_out,
        active_sheet=first,
    )


def export_sheet_pdf(sheet: OnixCalcSheet, out_path: str) -> int:
    vals = sheet.evaluate_all()
    max_r, max_c = 1, 1
    for ref in sheet.cells:
        m = CELL_REF_RE.fullmatch(ref)
        if m:
            max_c = max(max_c, col_to_index(m.group(1)) + 1)
            max_r = max(max_r, int(m.group(2)))
    lines = ["# %s (Aba: %s)" % (sheet.title, sheet.active_sheet), ""]
    for r in range(1, max_r + 1):
        row_items = [sheet.format_display("%s%d" % (index_to_col(c), r), vals.get("%s%d" % (index_to_col(c), r), "")) for c in range(min(max_c, 8))]
        if any(x != "" for x in row_items):
            lines.append(" | ".join("%-10s" % x[:10] for x in row_items))
    return export_pdf_lines(sheet.title, lines, out_path, footer_seal="Onix Office Calc PDF | %d celula(s)" % len(sheet.cells))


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
        if path.lower().endswith(".pptx"):
            return import_pptx(path)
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
            notes_txt = html.escape(str(sl.get("notes", "") or "Sem notas do apresentador."))
            slides_html.append(
                "<section class='%s' data-idx='%d' data-notes='%s'>"
                "<h1>%s</h1><p class='sub'>%s</p>%s"
                "<div class='foot'>%s &nbsp;|&nbsp; Slide %d / %d</div>"
                "</section>"
                % (
                    cls_name,
                    idx - 1,
                    notes_txt,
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
            ".nav{position:fixed;bottom:16px;left:28px;display:flex;gap:8px;align-items:center;}"
            ".presenter{position:fixed;bottom:64px;left:28px;right:28px;background:rgba(15,23,42,.92);color:#e2e8f0;border:1px solid %s;border-radius:10px;padding:12px 16px;display:none;font-size:.95rem;}"
            ".presenter.on{display:flex;justify-content:space-between;gap:16px;}"
            "button{background:%s;color:%s;border:none;padding:8px 14px;border-radius:6px;font-weight:700;cursor:pointer;}"
            "</style></head><body>%s"
            "<div id='presenter-bar' class='presenter'><span id='p-notes'></span><strong id='p-timer'>00:00</strong></div>"
            "<div class='nav'><button onclick='go(-1)'>Anterior</button><button onclick='go(1)'>Proximo</button><button onclick='toggleNotes()'>Notas (P)</button></div>"
            "<script>"
            "const s=[...document.querySelectorAll('.slide')];let i=0;const t0=Date.now();"
            "function show(n){i=(n+s.length)%%s.length;s.forEach((el,k)=>el.classList.toggle('active',k===i));document.getElementById('p-notes').textContent='Notas: '+(s[i].dataset.notes||'');}"
            "function go(d){show(i+d);}"
            "function toggleNotes(){document.getElementById('presenter-bar').classList.toggle('on');}"
            "setInterval(()=>{const sec=Math.floor((Date.now()-t0)/1000);document.getElementById('p-timer').textContent=String(Math.floor(sec/60)).padStart(2,'0')+':'+String(sec%%60).padStart(2,'0');},1000);"
            "document.addEventListener('keydown',e=>{if(e.key==='ArrowRight'||e.key===' ')go(1);if(e.key==='ArrowLeft')go(-1);if(e.key.toLowerCase()==='p')toggleNotes();});"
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
            th["accent"],
            th["bg"],
            "".join(slides_html),
        )


def export_pptx(deck: OnixSlidesDeck, out_path: str) -> int:
    """Exporta apresentacao para arquivo .pptx OpenXML valido (compativel com PowerPoint/Impress)."""
    slides = deck.slides or [{"layout": "cover", "title": deck.title, "subtitle": "", "bullets": []}]
    sld_ids_xml = []
    pres_rels_xml = []
    ct_overrides = [
        "<Override PartName='/ppt/presentation.xml' ContentType='application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml'/>"
    ]

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for idx, sl in enumerate(slides, 1):
            rid = "rId%d" % idx
            sld_ids_xml.append("<p:sldId id='%d' r:id='%s'/>" % (255 + idx, rid))
            pres_rels_xml.append(
                "<Relationship Id='%s' Type='http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide' Target='slides/slide%d.xml'/>"
                % (rid, idx)
            )
            ct_overrides.append(
                "<Override PartName='/ppt/slides/slide%d.xml' ContentType='application/vnd.openxmlformats-officedocument.presentationml.slide+xml'/>"
                % idx
            )
            paras = []
            if sl.get("subtitle"):
                paras.append("<a:p><a:r><a:rPr lang='pt-BR' sz='2000'/><a:t>%s</a:t></a:r></a:p>" % xml_escape(str(sl["subtitle"])))
            for b in sl.get("bullets", []):
                if str(b).strip():
                    paras.append("<a:p><a:r><a:rPr lang='pt-BR' sz='1800'/><a:t>* %s</a:t></a:r></a:p>" % xml_escape(str(b)))
            if not paras:
                paras.append("<a:p><a:endParaRPr lang='pt-BR'/></a:p>")

            slide_xml = (
                "<?xml version='1.0' encoding='UTF-8' standalone='yes'?>"
                "<p:sld xmlns:a='http://schemas.openxmlformats.org/drawingml/2006/main' "
                "xmlns:r='http://schemas.openxmlformats.org/officeDocument/2006/relationships' "
                "xmlns:p='http://schemas.openxmlformats.org/presentationml/2006/main'>"
                "<p:cSld><p:spTree>"
                "<p:nvGrpSpPr><p:cNvPr id='1' name=''/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>"
                "<p:grpSpPr><a:xfrm/></p:grpSpPr>"
                "<p:sp><p:nvSpPr><p:cNvPr id='2' name='Title'/><p:cNvSpPr/><p:nvPr/></p:nvSpPr>"
                "<p:spPr><a:xfrm><a:off x='457200' y='365760'/><a:ext cx='8229600' cy='1143000'/></a:xfrm></p:spPr>"
                "<p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:rPr lang='pt-BR' sz='3600' b='1'/>"
                "<a:t>%s</a:t></a:r></a:p></p:txBody></p:sp>"
                "<p:sp><p:nvSpPr><p:cNvPr id='3' name='Body'/><p:cNvSpPr/><p:nvPr/></p:nvSpPr>"
                "<p:spPr><a:xfrm><a:off x='457200' y='1600200'/><a:ext cx='8229600' cy='4572000'/></a:xfrm></p:spPr>"
                "<p:txBody><a:bodyPr/><a:lstStyle/>%s</p:txBody></p:sp>"
                "</p:spTree></p:cSld></p:sld>"
            ) % (xml_escape(str(sl.get("title", "Slide %d" % idx))), "".join(paras))
            zf.writestr("ppt/slides/slide%d.xml" % idx, slide_xml.encode("utf-8"))

        pres_xml = (
            "<?xml version='1.0' encoding='UTF-8' standalone='yes'?>"
            "<p:presentation xmlns:a='http://schemas.openxmlformats.org/drawingml/2006/main' "
            "xmlns:r='http://schemas.openxmlformats.org/officeDocument/2006/relationships' "
            "xmlns:p='http://schemas.openxmlformats.org/presentationml/2006/main'>"
            "<p:sldIdLst>%s</p:sldIdLst>"
            "<p:sldSz cx='9144000' cy='6858000' type='screen4x3'/>"
            "<p:notesSz cx='6858000' cy='9144000'/></p:presentation>"
        ) % "".join(sld_ids_xml)

        pres_rels = (
            "<?xml version='1.0' encoding='UTF-8' standalone='yes'?>"
            "<Relationships xmlns='http://schemas.openxmlformats.org/package/2006/relationships'>%s</Relationships>"
        ) % "".join(pres_rels_xml)

        root_rels = (
            "<?xml version='1.0' encoding='UTF-8' standalone='yes'?>"
            "<Relationships xmlns='http://schemas.openxmlformats.org/package/2006/relationships'>"
            "<Relationship Id='rId1' Type='http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument' Target='ppt/presentation.xml'/>"
            "</Relationships>"
        )
        content_types = (
            "<?xml version='1.0' encoding='UTF-8' standalone='yes'?>"
            "<Types xmlns='http://schemas.openxmlformats.org/package/2006/content-types'>"
            "<Default Extension='rels' ContentType='application/vnd.openxmlformats-package.relationships+xml'/>"
            "<Default Extension='xml' ContentType='application/xml'/>%s</Types>"
        ) % "".join(ct_overrides)

        zf.writestr("[Content_Types].xml", content_types.encode("utf-8"))
        zf.writestr("_rels/.rels", root_rels.encode("utf-8"))
        zf.writestr("ppt/presentation.xml", pres_xml.encode("utf-8"))
        zf.writestr("ppt/_rels/presentation.xml.rels", pres_rels.encode("utf-8"))
    return atomic_write_bytes(out_path, buf.getvalue())


def import_pptx(path: str) -> OnixSlidesDeck:
    """Importa arquivo .pptx OpenXML real para OnixSlidesDeck (com protecao anti-ZipBomb/XXE)."""
    a_ns = "{http://schemas.openxmlformats.org/drawingml/2006/main}"
    slides = []
    with zipfile.ZipFile(path, "r") as zf:
        _validate_ooxml_zip(zf)
        slide_files = sorted(
            (n for n in zf.namelist() if n.startswith("ppt/slides/slide") and n.endswith(".xml")),
            key=lambda s: int(re.search(r"(\d+)\.xml$", s).group(1)) if re.search(r"(\d+)\.xml$", s) else 0,
        )
        for sf in slide_files:
            root = _safe_read_xml(zf, sf)
            texts = []
            for p_el in root.iter(a_ns + "p"):
                ln = "".join(t.text or "" for t in p_el.iter(a_ns + "t")).strip()
                if ln:
                    texts.append(ln)
            title = texts[0] if texts else "Slide"
            subtitle = texts[1] if len(texts) > 1 and not texts[1].startswith("*") else ""
            bullets = [t.lstrip("* ").strip() for t in texts[(2 if subtitle else 1):]]
            slides.append({
                "layout": "cover" if (not bullets and len(slides) == 0) else "bullets",
                "title": title,
                "subtitle": subtitle,
                "bullets": bullets,
            })
    return OnixSlidesDeck(title=os.path.splitext(os.path.basename(path))[0], slides=slides or None)


def export_deck_pdf(deck: OnixSlidesDeck, out_path: str) -> int:
    lines = []
    for idx, sl in enumerate(deck.slides, 1):
        lines.append("# Slide %d: %s" % (idx, sl.get("title", "")))
        if sl.get("subtitle"):
            lines.append("## " + str(sl["subtitle"]))
        for b in sl.get("bullets", []):
            if str(b).strip():
                lines.append("  * " + str(b))
        if sl.get("notes"):
            lines.append("  [Notas] " + str(sl["notes"]))
        lines.append("")
    return export_pdf_lines(deck.title, lines, out_path, footer_seal="Onix Office Slides PDF | %d slide(s)" % len(deck.slides))


def render_svg_chart(labels: list, values: list, kind: str = "bar", title: str = "Grafico Onix Calc") -> str:
    """Renderiza grafico SVG nativo (bar/line/pie) 100% stdlib, sem dependencias."""
    pairs = [(str(l)[:18], float(v)) for l, v in zip(labels or [], values or [])]
    w, h = 640, 320
    palette = ("#38bdf8", "#34d399", "#a78bfa", "#fbbf24", "#f87171", "#22d3ee", "#fb7185", "#60a5fa")
    parts = [
        "<svg xmlns='http://www.w3.org/2000/svg' width='%d' height='%d' viewBox='0 0 %d %d'>" % (w, h, w, h),
        "<rect width='100%%' height='100%%' fill='#070b14' rx='12'/>",
        "<text x='20' y='30' fill='#e2e8f0' font-family='Segoe UI,sans-serif' font-size='15' font-weight='bold'>%s</text>"
        % html.escape(str(title)),
    ]
    if not pairs:
        parts.append("<text x='20' y='70' fill='#94a3b8' font-family='Segoe UI,sans-serif' font-size='12'>Sem dados numericos.</text></svg>")
        return "\n".join(parts)

    k = str(kind or "bar").strip().lower()
    max_v = max(max(abs(v) for _, v in pairs), 1.0)
    if k == "line":
        pts = []
        step_x = (w - 90.0) / max(1, len(pairs) - 1)
        for idx, (lbl, val) in enumerate(pairs):
            x = 48.0 + idx * step_x
            y = 260.0 - (max(0.0, val) / max_v) * 190.0
            pts.append("%.1f,%.1f" % (x, y))
            parts.append("<circle cx='%.1f' cy='%.1f' r='4' fill='#38bdf8'/>" % (x, y))
            parts.append("<text x='%.1f' y='282' text-anchor='middle' fill='#94a3b8' font-size='10'>%s</text>" % (x, html.escape(lbl[:10])))
        parts.append("<polyline fill='none' stroke='#38bdf8' stroke-width='2.5' points='%s'/>" % " ".join(pts))
    elif k == "pie":
        tot = sum(max(0.0, v) for _, v in pairs) or 1.0
        cx, cy, rad = 165.0, 175.0, 95.0
        ang = -math.pi / 2.0
        for idx, (lbl, val) in enumerate(pairs):
            frac = max(0.0, val) / tot
            sweep = frac * 2.0 * math.pi
            col = palette[idx % len(palette)]
            if frac >= 0.999:
                parts.append("<circle cx='%.1f' cy='%.1f' r='%.1f' fill='%s'/>" % (cx, cy, rad, col))
            elif sweep > 0.001:
                x1, y1 = cx + rad * math.cos(ang), cy + rad * math.sin(ang)
                x2, y2 = cx + rad * math.cos(ang + sweep), cy + rad * math.sin(ang + sweep)
                large = 1 if sweep > math.pi else 0
                parts.append(
                    "<path d='M %.1f %.1f L %.1f %.1f A %.1f %.1f 0 %d 1 %.1f %.1f Z' fill='%s'/>"
                    % (cx, cy, x1, y1, rad, rad, large, x2, y2, col)
                )
            ly = 75 + idx * 22
            if ly < 300:
                parts.append("<rect x='320' y='%d' width='12' height='12' rx='3' fill='%s'/>" % (ly - 10, col))
                parts.append("<text x='340' y='%d' fill='#cbd5e1' font-size='11'>%s (%.1f%%)</text>" % (ly, html.escape(lbl), frac * 100.0))
            ang += sweep
    else:
        bar_w = max(14.0, min(52.0, (w - 80.0) / max(1, len(pairs)) - 10.0))
        gap = (w - 80.0) / max(1, len(pairs))
        for idx, (lbl, val) in enumerate(pairs):
            bh = (max(0.0, val) / max_v) * 190.0
            x = 46.0 + idx * gap
            y = 260.0 - bh
            col = palette[idx % len(palette)]
            parts.append("<rect x='%.1f' y='%.1f' width='%.1f' height='%.1f' rx='4' fill='%s'/>" % (x, y, bar_w, bh, col))
            parts.append("<text x='%.1f' y='%.1f' fill='#e2e8f0' font-size='10'>%.1f</text>" % (x, max(48.0, y - 5.0), val))
            parts.append("<text x='%.1f' y='282' fill='#94a3b8' font-size='10'>%s</text>" % (x, html.escape(lbl[:10])))
    parts.append("</svg>")
    return "\n".join(parts)


def build_executive_deck_from_hub(hub) -> OnixSlidesDeck:
    """Gera apresentacao executiva pronta para diretoria a partir da telemetria viva do OnixSystemHub."""
    from onixos.security.compliance_engine import evaluate_compliance

    hm = hub.health_matrix()
    comp = evaluate_compliance(hub=hub, config=hub.config, router=hub.router, audit_log=hub.audit_log)
    ips = hub.router.active_defense.status()
    s = hm["subsystems"]
    slides = [
        {
            "layout": "cover",
            "title": "Onix OS v%s - Revisao Executiva Zero-Trust" % hm["version"],
            "subtitle": "Compliance %.1f%% (%s) | DEFCON %d | %d Subsistemas" % (
                comp["overall_score_pct"], comp["grade"], ips["defcon"], len(s)
            ),
            "bullets": [],
            "notes": "Apresentacao gerada automaticamente a partir da telemetria auditada SHA-256.",
        },
        {
            "layout": "bullets",
            "title": "Postura de Seguranca & Conformidade",
            "subtitle": "NIST SP 800-207, OWASP LLM/Agentic, ISO 27001 e CIS v8",
            "bullets": [
                "Score Global de Conformidade: %.1f%% (Nota %s, %d/%d controles PASS)"
                % (comp["overall_score_pct"], comp["grade"], comp["passed"], comp["total"]),
                "Trilha AuditLog SHA-256: %s (%d eventos encadeados)"
                % ("INTEGRA" if hm["security"]["audit_chain_ok"] else "ALERTA", hm["security"]["audit_events"]),
                "Active Defense IDS/IPS: DEFCON %d (%s) | Lockdown=%s"
                % (ips["defcon"], ips["label"], "ATIVO" if ips["lockdown"] else "INATIVO"),
                "Base TCB Memory-Safe: %.2f%% | Dependencias Externas: %d"
                % (s["github_os"]["memory_safe_pct"], s["github_os"]["external_deps"]),
            ],
            "notes": "Destacar zero dependencias externas e conformidade continua automatizada.",
        },
        {
            "layout": "bullets",
            "title": "IA 16D, Time-Travel & Kernel MCP",
            "subtitle": "Governanca de agentes autonomos com reversibilidade total",
            "bullets": [
                "Cerebro Onix IA: %dD / %d camadas | %d memorias D10 | %d artigos locais"
                % (s["brain_16d"]["dimensions"], s["brain_16d"]["layers"], s["brain_16d"]["memories"], s["brain_16d"]["wiki_articles"]),
                "Time-Travel Engine: %d passos registrados | %d checkpoints reversiveis (Diff/Undo/Replay/Branches)"
                % (s["time_travel"]["steps"], s["time_travel"]["undo_ready"]),
                "Kernel MCP Zero-Trust: protocolo %s com %d ferramentas sob D8 e File Jail"
                % (s["mcp_zero_trust"]["protocol"], s["mcp_zero_trust"]["tools_count"]),
                "Recursos do Host: RAM=%s%% | Disco=%s%% | SMF=%d/%d ONLINE"
                % (s["resources"]["ram_pct"], s["resources"]["disk_pct"], s["unix_bsd"]["smf_online"], s["unix_bsd"]["smf_total"]),
            ],
            "notes": "Demonstrar rollback atomico e replay comparativo em matriz de dominios.",
        },
    ]
    return OnixSlidesDeck(title="Revisao Executiva Onix OS v%s" % hm["version"], theme="cyber", slides=slides)
