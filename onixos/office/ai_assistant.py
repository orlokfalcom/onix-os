"""Onix Office Zero-Trust AI Assistant (100% offline/local, stdlib, zero telemetria).

Recursos:
- Calc: traduz pedidos em portugues/ingles natural para formulas Calc validas e explica erros (#DIV/0!, #CIRC!, etc.).
- Writer: gera resumo executivo estruturado a partir dos cabecalhos e estatisticas do documento.
- Slides: gera apresentacao executiva (OnixSlidesDeck) automaticamente a partir de uma planilha Calc.
"""

import re

from onixos.core.logging_core import log_recoverable
from onixos.office.engine import OnixCalcSheet, OnixSlidesDeck, OnixWriterDoc

ERROR_EXPLANATIONS = {
    "#DIV/0!": "Divisao por zero detectada. Envolva com =SEERRO(sua_formula, 0) para tratar com seguranca.",
    "#CIRC!": "Referencia circular: uma celula depende de si mesma direta ou indiretamente.",
    "#REF!": "Referencia de celula invalida ou fora dos limites da planilha.",
    "#VALOR!": "Tipo de dado incompativel na operacao (ex.: texto usado como numero).",
    "#NOME?": "Funcao ou nome desconhecido. Verifique ortografia (ex.: SOMA, MEDIA, PROCX, SOMASES).",
    "#N/D": "Valor nao encontrado na pesquisa (PROCV/PROCX/CORRESP).",
}


def explain_calc_error(code: str) -> str:
    key = str(code or "").strip().upper()
    for err_k, desc in ERROR_EXPLANATIONS.items():
        if err_k in key:
            return "%s -> %s" % (err_k, desc)
    return "Dica Calc: confira parenteses, aspas em textos e nomes de funcoes (SOMA, MEDIA, SE, PROCX, SOMASES)."


def _extract_col(text: str, default: str = "G") -> str:
    m = re.search(r"\b(?:coluna|col)\s+([a-zA-Z])\b", text, re.IGNORECASE)
    if m:
        return m.group(1).upper()
    m2 = re.search(r"\b([A-Z])\d+:[A-Z]\d+\b", text)
    if m2:
        return m2.group(1).upper()
    return default


def _extract_range(text: str, default_col: str = "G", default_rows: tuple = (2, 11)) -> str:
    m = re.search(r"\b([A-Za-z]+\d+:[A-Za-z]+\d+)\b", text)
    if m:
        return m.group(1).upper()
    col = _extract_col(text, default=default_col)
    return "%s%d:%s%d" % (col, default_rows[0], col, default_rows[1])


def nl_to_calc_formula(prompt: str, default_col: str = "G") -> dict:
    """Converte linguagem natural (PT/EN) em formula Onix Calc deterministica."""
    raw = str(prompt or "").strip()
    low = raw.lower()

    for err_k in ERROR_EXPLANATIONS:
        if err_k.lower() in low:
            return {"formula": "", "explanation": explain_calc_error(err_k)}

    dates = re.findall(r"\b(\d{4}-\d{2}-\d{2})\b", raw)
    if len(dates) >= 2 and any(k in low for k in ("dia", "day", "diferenca", "entre")):
        f = '=DIAS("%s","%s")' % (dates[0], dates[1])
        return {"formula": f, "explanation": "Calcula numero de dias entre %s e %s." % (dates[0], dates[1])}

    rng = _extract_range(raw, default_col=default_col)
    q_match = re.search(r'"([^"]+)"|\'([^\']+)\'', raw)
    crit = (q_match.group(1) or q_match.group(2)) if q_match else ("ELITE" if "elite" in low else ("ALTO" if "alto" in low else ""))

    if any(k in low for k in ("somases", "somar quando", "soma condicional", "soma se", "somase")):
        val_rng = _extract_range(raw, default_col="G")
        crit_rng = "H2:H11"
        c_val = crit or "ELITE"
        f = '=SOMASES(%s,%s,"%s")' % (val_rng, crit_rng, c_val)
        return {"formula": f, "explanation": "Soma condicional de %s onde %s = '%s'." % (val_rng, crit_rng, c_val)}

    if any(k in low for k in ("contar", "conte", "quantos", "count")) and crit:
        c_col = _extract_col(raw, default="H")
        c_rng = "%s2:%s11" % (c_col, c_col)
        f = '=CONTSE(%s,"%s")' % (c_rng, crit)
        return {"formula": f, "explanation": "Conta ocorrencias de '%s' em %s." % (crit, c_rng)}

    if any(k in low for k in ("desvio", "stdev", "desvpad")):
        f = "=ARRED(DESVPAD(%s),2)" % rng
        return {"formula": f, "explanation": "Desvio padrao amostral arredondado de %s." % rng}

    if any(k in low for k in ("mediana", "median")):
        f = "=ARRED(MEDIANA(%s),2)" % rng
        return {"formula": f, "explanation": "Mediana de %s." % rng}

    if any(k in low for k in ("unico", "unique", "distint")):
        u_col = _extract_col(raw, default="H")
        f = "=UNICO(%s2:%s11)" % (u_col, u_col)
        return {"formula": f, "explanation": "Lista valores distintos em %s2:%s11." % (u_col, u_col)}

    if any(k in low for k in ("media", "average", "avg")):
        f = "=ARRED(MEDIA(%s),2)" % rng
        return {"formula": f, "explanation": "Media aritmetica arredondada de %s." % rng}

    if any(k in low for k in ("maior", "maximo", "max", "topo")):
        f = "=MAX(%s)" % rng
        return {"formula": f, "explanation": "Maior valor no intervalo %s." % rng}

    if any(k in low for k in ("menor", "minimo", "min")):
        f = "=MIN(%s)" % rng
        return {"formula": f, "explanation": "Menor valor no intervalo %s." % rng}

    if any(k in low for k in ("soma", "total", "sum")):
        f = "=SOMA(%s)" % rng
        return {"formula": f, "explanation": "Soma total do intervalo %s." % rng}

    if any(k in low for k in ("cont", "count")):
        f = "=CONT(%s)" % rng
        return {"formula": f, "explanation": "Contagem de celulas preenchidas em %s." % rng}

    # Integracao com o Cerebro Onix IA 16D (Matematica AST segura)
    try:
        from onixos.brain.offline_cortex import safe_eval_math

        if any(c in raw for c in "+-*/^") or "sqrt(" in low:
            val = safe_eval_math(raw.lstrip("="))
            fmt = str(int(round(val))) if abs(val - round(val)) < 1e-9 else ("%.4f" % val).rstrip("0").rstrip(".")
            return {
                "formula": "=%s" % raw.lstrip("="),
                "explanation": "Calculo verificado pelo Cerebro Onix IA (AST seguro): resultado = %s." % fmt,
            }
    except Exception as exc:
        log_recoverable("office.ai_assistant", "fallback local na ponte IA 16D", exc)

    return {
        "formula": "=ARRED(MEDIA(%s),2)" % rng,
        "explanation": "Sugestao padrao (media de %s). Dica: mencione soma, media, mediana, max, min, contar 'ELITE', somase ou dias." % rng,
    }


def summarize_writer_doc(doc: OnixWriterDoc) -> str:
    """Gera resumo executivo estruturado (100% local) a partir de um OnixWriterDoc."""
    st = doc.stats()
    headings = []
    bullets = []
    for raw in (doc.body or "").splitlines():
        s = raw.strip()
        if s.startswith("#"):
            headings.append(s.lstrip("#").strip())
        elif s.startswith(("-", "*")) and len(bullets) < 5:
            bullets.append(s[1:].strip())
    lines = [
        "## Resumo Executivo (IA Local Zero-Trust)",
        "- Titulo: %s | Palavras: %d | Leitura: ~%d min" % (st["title"], st["words"], st["reading_minutes"]),
        "- Secoes identificadas: %s" % (", ".join(headings[:6]) if headings else "(sem cabecalhos)"),
    ]
    if bullets:
        lines.append("- Pontos-chave:")
        for b in bullets[:4]:
            lines.append("  * %s" % b[:88])
    # Integracao com o Cerebro Onix IA 16D (resumo extrativo TF-IDF + dimensao dominante)
    try:
        from onixos.brain.cognitive_v7 import compute_adaptive_budget
        from onixos.brain.connectome_16d import Connectome16D
        from onixos.brain.offline_cortex import summarize_extractive

        plain = " ".join(ln.lstrip("#-* ").strip() for ln in (doc.body or "").splitlines() if ln.strip())
        if len(plain) >= 30:
            prop = Connectome16D().propagate(plain[:400])
            ext_sum = summarize_extractive(plain, max_sentences=2)
            bud = compute_adaptive_budget(plain[:400])
            lines.append("- Sintese Onix IA 16D (%s | %s): %s" % (prop["dominant_id"], bud["compute_tier"], ext_sum[:180]))
    except Exception as exc:
        log_recoverable("office.ai_assistant", "fallback local na ponte IA 16D", exc)
    return "\n".join(lines)


def audit_document_sovereign(text: str, title: str = "documento") -> dict:
    """ONIX Sovereign Guard v7.0: auditoria documental LGPD/GDPR + bloqueio de prompt injection indireta."""
    from onixos.brain.cognitive_v7 import ConstitutionalSelfCritique
    from onixos.brain.knowledge_graph import redact_pii_and_secrets
    from onixos.security.active_defense import deep_threat_scan

    raw = str(text or "")
    scan = deep_threat_scan(raw)
    dlp = redact_pii_and_secrets(raw)
    const = ConstitutionalSelfCritique().audit_and_refine(raw)

    indirect_injection = scan["threats_count"] > 0
    pii_found = int(dlp["redactions_count"])
    verdict = "BLOCKED_INJECTION" if indirect_injection else ("SANITIZED_LGPD" if pii_found > 0 else "CLEAN")
    return {
        "schema": "onix-sovereign-guard/1.0",
        "title": str(title or "documento"),
        "verdict": verdict,
        "safe_for_ai": not indirect_injection,
        "indirect_injection_detected": indirect_injection,
        "risk_level": scan["risk_level"],
        "threats": scan["threats"],
        "pii_redactions_count": pii_found,
        "pii_categories": dlp["categories"],
        "constitutional_score": const["constitutional_score"],
        "sanitized_text": dlp["redacted"],
    }


def format_sovereign_guard_report(rep: dict) -> str:
    lines = [
        "=== ONIX v7.0 Sovereign Document Guard (LGPD/GDPR + Anti-Injection Indireta) ===",
        "  Documento         : %s" % rep["title"],
        "  Veredito          : %s | Seguro p/ IA=%s | Risco=%s"
        % (rep["verdict"], "SIM" if rep["safe_for_ai"] else "NAO", rep["risk_level"]),
        "  Score Constituc.  : %.1f/100" % rep["constitutional_score"],
        "  Redacoes LGPD/DLP : %d (%s)" % (rep["pii_redactions_count"], ", ".join(rep["pii_categories"]) or "nenhuma"),
        "  Ameacas Indiretas : %s" % (", ".join(rep["threats"]) or "nenhuma"),
    ]
    return "\n".join(lines)


def deck_from_sheet(sheet: OnixCalcSheet) -> OnixSlidesDeck:
    """Converte uma planilha OnixCalcSheet em apresentacao executiva OnixSlidesDeck."""
    vals = sheet.evaluate_all()
    piv = sheet.pivot_summary("H", "G")
    slides = [
        {
            "title": sheet.title,
            "subtitle": "Apresentacao Gerada Automaticamente | Onix Office IA Zero-Trust",
            "bullets": [],
            "layout": "cover",
        }
    ]
    kpi_bullets = [
        "Total de celulas avaliadas: %d" % len(vals),
        "Abas na planilha: %d (%s)" % (len(sheet.list_sheets()), ", ".join(sheet.list_sheets()[:4])),
    ]
    if piv:
        for grp in piv[:4]:
            kpi_bullets.append("Tier %s: %d itens | Media %.2f | Max %.2f" % (grp["group"], grp["count"], grp["avg"], grp["max"]))
    slides.append({
        "title": "Resumo Analitico & KPIs",
        "subtitle": "Consolidacao Pivot Automatica",
        "bullets": kpi_bullets,
        "layout": "kpi",
    })
    return OnixSlidesDeck(title="Resumo - %s" % sheet.title, theme="cyber", slides=slides)
