"""OnixMCPServer - Servidor & Sandbox MCP (Model Context Protocol, JSON-RPC 2.0) Nativo.

Expoe o Onix OS v6.0 como um kernel seguro de ferramentas para qualquer agente externo
(Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI, Ollama, agentes customizados)
sobre `stdio` (`python main.py --mcp`) ou loopback HTTP (`POST /mcp`).

Seguranca Zero-Trust nativa em cada chamada MCP:
  1. Varredura D8 (Ciber-Imunidade) contra prompt injection/SQLi/XSS/SSRF;
  2. Validacao obrigatoria pelo Router Zero-Trust (PermissionPolicy + Pledge + File Jail);
  3. Auto-checkpoint Time-Travel antes de qualquer mutacao permitida (opt-in --mcp-allow-write);
  4. Trilha criptografica AuditLog SHA-256 em tempo real.
"""

import json
import sys

from onixos import __version__
from onixos.brain.offline_cortex import scan_d8_cyber_immunity
from onixos.core.intent import Action, Intent
from onixos.core.plan9_vfs import Plan9VirtualFS
from onixos.core.prompt_engine import PROMPT_TEMPLATES

MCP_PROTOCOL_VERSION = "2024-11-05"

MCP_TOOLS_SPEC = (
    {
        "name": "onix_hub_status",
        "description": "Retorna o mapa unificado dos 8 subsistemas integrados do Onix OS.",
        "agent": "system",
        "verb": "hub_status",
        "inputSchema": {"type": "object", "properties": {"fmt": {"type": "string", "enum": ["text", "json"]}}},
    },
    {
        "name": "onix_system_doctor",
        "description": "Executa o diagnostico profissional de 10 pilares (System Doctor).",
        "agent": "system",
        "verb": "doctor",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "onix_memory_disk",
        "description": "Le em tempo real memoria RAM, Swap e discos montados.",
        "agent": "system",
        "verb": "memory_disk",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "onix_brain_think",
        "description": "Consulta o Cerebro Onix IA 16D (raciocinio D1, matematica AST, RAG local e D8).",
        "agent": "_brain",
        "verb": "think",
        "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]},
    },
    {
        "name": "onix_files_list",
        "description": "Lista arquivos e pastas respeitando estritamente o File Jail.",
        "agent": "files",
        "verb": "list",
        "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}},
    },
    {
        "name": "onix_files_read",
        "description": "Le arquivo texto respeitando o File Jail e limite de tamanho.",
        "agent": "files",
        "verb": "read",
        "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
    },
    {
        "name": "onix_files_write",
        "description": "Escreve arquivo atomicamente com Time-Travel auto-checkpoint (requer --mcp-allow-write).",
        "agent": "files",
        "verb": "write",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
            "required": ["path", "content"],
        },
    },
    {
        "name": "onix_files_rg",
        "description": "Busca regex recursiva estilo ripgrep sob File Jail.",
        "agent": "files",
        "verb": "rg_search",
        "inputSchema": {
            "type": "object",
            "properties": {"pattern": {"type": "string"}, "path": {"type": "string"}},
            "required": ["pattern"],
        },
    },
    {
        "name": "onix_secops_hash_id",
        "description": "Identifica formatos de hash/JWT (estilo Kali hashid).",
        "agent": "secops",
        "verb": "hash_id",
        "inputSchema": {"type": "object", "properties": {"sample": {"type": "string"}}, "required": ["sample"]},
    },
    {
        "name": "onix_secops_yara",
        "description": "Varre arquivo contra assinaturas defensivas YARA-X sob File Jail.",
        "agent": "secops",
        "verb": "yara_scan",
        "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
    },
    {
        "name": "onix_defense_hardening",
        "description": "Avalia postura defensiva Zero-Trust do sistema.",
        "agent": "defense",
        "verb": "hardening_check",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "onix_timeline",
        "description": "Exibe a linha do tempo Time-Travel com checkpoints de rollback.",
        "agent": "system",
        "verb": "timeline",
        "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer"}}},
    },
    {
        "name": "onix_rollback",
        "description": "Executa rollback Time-Travel atomico para um step_id (requer --mcp-allow-write).",
        "agent": "system",
        "verb": "time_rollback",
        "inputSchema": {"type": "object", "properties": {"step_id": {"type": "string"}}, "required": ["step_id"]},
    },
    {
        "name": "onix_replay",
        "description": "Reexecuta deterministicamente um passo da timeline em modo dry-run sob outro dominio/papel.",
        "agent": "system",
        "verb": "time_replay",
        "inputSchema": {
            "type": "object",
            "properties": {"step_id": {"type": "string"}, "domain": {"type": "string"}, "role": {"type": "string"}},
            "required": ["step_id"],
        },
    },
    {
        "name": "onix_time_diff",
        "description": "Gera unified diff real comparando o snapshot pre-acao de um passo com o estado atual no disco.",
        "agent": "system",
        "verb": "time_diff",
        "inputSchema": {"type": "object", "properties": {"step_id": {"type": "string"}}, "required": ["step_id"]},
    },
    {
        "name": "onix_time_proof",
        "description": "Emite e verifica recibo criptografico assinado Ed25519 para um passo da timeline Time-Travel.",
        "agent": "system",
        "verb": "time_proof",
        "inputSchema": {"type": "object", "properties": {"step_id": {"type": "string"}}, "required": ["step_id"]},
    },
    {
        "name": "onix_compliance_audit",
        "description": "Executa auditoria executiva de conformidade (NIST SP 800-207, OWASP LLM/Agentic, ISO 27001, CIS v8).",
        "agent": "defense",
        "verb": "compliance_audit",
        "inputSchema": {"type": "object", "properties": {"fmt": {"type": "string", "enum": ["text", "json"]}}},
    },
    {
        "name": "onix_ips_status",
        "description": "Consulta o motor IDS/IPS ativo (nivel DEFCON 5..1, incidentes recentes e modo Auto-Lockdown).",
        "agent": "shield",
        "verb": "ips_status",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "onix_verify_ir_pack",
        "description": "Verifica assinatura Ed25519 e hashes SHA-256 de um Pacote Forense IR (.zip) sob File Jail.",
        "agent": "defense",
        "verb": "verify_incident_bundle",
        "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
    },
    {
        "name": "onix_mitre_heatmap",
        "description": "Retorna correlacao e heatmap MITRE ATT&CK (text, json ou svg) da janela ativa do IDS/IPS.",
        "agent": "shield",
        "verb": "mitre_heatmap",
        "inputSchema": {"type": "object", "properties": {"fmt": {"type": "string", "enum": ["text", "json", "svg"]}}},
    },
    {
        "name": "onix_chaos_drill",
        "description": "Executa Purple Team Chaos Security Drill com metricas MTTD/MTTR e cobertura MITRE ATT&CK.",
        "agent": "shield",
        "verb": "chaos_drill",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "onix_time_replay_matrix",
        "description": "Executa Replay Deterministico em matriz completa (5 dominios x 4 papeis RBAC) para um passo.",
        "agent": "system",
        "verb": "time_replay_matrix",
        "inputSchema": {"type": "object", "properties": {"step_id": {"type": "string"}}, "required": ["step_id"]},
    },
    {
        "name": "onix_audit_merkle",
        "description": "Gera raiz Merkle SHA-256 assinada em Ed25519 sobre AuditLog e Time-Travel Timeline.",
        "agent": "system",
        "verb": "time_merkle",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "onix_dlp_redact",
        "description": "Executa filtro DLP (Data Loss Prevention) redigindo PII, chaves AWS/GitHub, JWTs e segredos.",
        "agent": "_dlp",
        "verb": "redact",
        "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]},
    },
    {
        "name": "onix_a2a_card",
        "description": "Retorna o A2A Agent Card assinado em Ed25519 (/.well-known/agent.json) com SPIFFE ID.",
        "agent": "system",
        "verb": "a2a_card",
        "inputSchema": {"type": "object", "properties": {"fmt": {"type": "string", "enum": ["text", "json"]}}},
    },
    {
        "name": "onix_pqc_status",
        "description": "Verifica prontidao Pos-Quantica (NIST FIPS 203 ML-KEM / FIPS 204 ML-DSA + Ed25519).",
        "agent": "system",
        "verb": "pqc_status",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "onix_slsa_attest",
        "description": "Gera e verifica atestacao in-toto Statement v1 + SLSA Provenance v1.0 (envelope DSSE Ed25519).",
        "agent": "system",
        "verb": "slsa_attest",
        "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}},
    },
    {
        "name": "onix_sigma_scan",
        "description": "Avalia regras SigmaHQ sobre eventos recentes do AuditLog Zero-Trust (ou comando/amostra read-only).",
        "agent": "shield",
        "verb": "sigma_scan",
        "inputSchema": {
            "type": "object",
            "properties": {"limit": {"type": "integer"}, "command": {"type": "string"}},
        },
    },
    {
        "name": "onix_sandbox_status",
        "description": "Inspeciona backends de isolamento multi-camada (MicroVM / WASI / OS Jail / Stdlib).",
        "agent": "system",
        "verb": "sandbox_status",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "onix_hw_attest",
        "description": "Inspeciona Hardware Keystore (Windows DPAPI / TPM 2.0 / Keychain) e Confidential Computing TEE.",
        "agent": "system",
        "verb": "hw_security",
        "inputSchema": {"type": "object", "properties": {"test_seal": {"type": "boolean"}}},
    },
    {
        "name": "onix_formal_verify",
        "description": "Executa verificacao formal exaustiva das 5 invariantes de seguranca do kernel Zero-Trust (estilo seL4).",
        "agent": "system",
        "verb": "formal_verify",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "onix_llm_status",
        "description": "Consulta a ponte LocalAIBridge (Ollama / llama.cpp / Whisper / Kokoro) protegida por DLP + D8.",
        "agent": "system",
        "verb": "llm_bridge",
        "inputSchema": {"type": "object", "properties": {"prompt": {"type": "string"}, "model": {"type": "string"}}},
    },
    {
        "name": "onix_v7_cognitive_ask",
        "description": "Executa raciocinio cognitivo ONIX v7.0 (System 1/2, SU(2) 16D, SAT/Bhaskara, Debate 4 Papeis e Prova Merkle).",
        "agent": "system",
        "verb": "v7_think",
        "inputSchema": {
            "type": "object",
            "properties": {
                "prompt": {"type": "string"},
                "fmt": {"type": "string", "enum": ["text", "json"]},
            },
            "required": ["prompt"],
        },
    },
    {
        "name": "onix_v7_ledger_verify",
        "description": "Verifica integridade matematica da cadeia Merkle Proof-of-Reasoning do ONIX v7.0.",
        "agent": "system",
        "verb": "v7_ledger_verify",
        "inputSchema": {"type": "object", "properties": {"fmt": {"type": "string", "enum": ["text", "json"]}}},
    },
    {
        "name": "onix_v7_compute_budget",
        "description": "Calcula o orcamento cognitivo adaptativo System 1 <-> System 2 para um prompt.",
        "agent": "system",
        "verb": "v7_budget",
        "inputSchema": {
            "type": "object",
            "properties": {
                "prompt": {"type": "string"},
                "fmt": {"type": "string", "enum": ["text", "json"]},
            },
            "required": ["prompt"],
        },
    },
    {
        "name": "onix_sre_preflight",
        "description": "Executa SRE Production Preflight Gate (Python, disco, PRAGMA integrity_check, AST, cadeias e v7 ledger).",
        "agent": "system",
        "verb": "sre_preflight",
        "inputSchema": {"type": "object", "properties": {"fmt": {"type": "string", "enum": ["text", "json"]}}},
    },
    {
        "name": "onix_sre_metrics",
        "description": "Exporta metricas OpenMetrics / Prometheus em tempo real do Onix OS v7.0.",
        "agent": "system",
        "verb": "sre_metrics",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "onix_sovereign_doc_guard",
        "description": "Auditoria documental ONIX Sovereign Guard (LGPD/GDPR DLP + bloqueio de prompt injection indireta).",
        "agent": "office",
        "verb": "sovereign_guard",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "text": {"type": "string"},
                "fmt": {"type": "string", "enum": ["text", "json"]},
            },
        },
    },
)

MCP_RESOURCES_SPEC = (
    ("onix:///onix/hub", "Onix System Hub", "Estado unificado dos 10 subsistemas"),
    ("onix:///onix/brain", "Onix IA 16D Brain", "Status do Connectoma 16D e memoria"),
    ("onix:///onix/timeline", "Time-Travel Timeline", "Linha do tempo de checkpoints e rollbacks"),
    ("onix:///onix/compliance", "Compliance Audit", "Score executivo NIST/OWASP/ISO27001/CIS"),
    ("onix:///onix/ips", "Active Defense IDS/IPS", "Nivel DEFCON, ataques bloqueados e Auto-Lockdown"),
    ("onix:///onix/pledge", "OpenBSD Pledge/Unveil", "Promessas ativas no Router"),
    ("onix:///onix/watchdog", "SystemWatchdog", "Saude e auto-cura SMF/Veriexec/Time-Travel"),
    ("onix:///onix/ecosystem", "20-Tool Ecosystem", "Inventario NATIVE_BIN + STDLIB_BUILTIN"),
    ("onix:///onix/v7/status", "ONIX v7.0 Cognitive Engine", "Telemetria 16D SU(2), System 1/2 e Neuroplasticity Hub"),
    ("onix:///onix/v7/ledger", "ONIX v7.0 Merkle Proof Ledger", "Verificacao da cadeia criptografica de prova de raciocinio"),
    ("onix:///onix/sre/preflight", "SRE Production Preflight", "Checklist de pre-voo de producao (SQLite, AST, cadeias)"),
    ("onix:///onix/sre/metrics", "Prometheus OpenMetrics", "Metricas SRE em tempo real prontas para scrape"),
)


class OnixMCPServer:
    """Servidor JSON-RPC 2.0 compativel com Model Context Protocol (Zero-Trust)."""

    def __init__(self, hub, allow_mutations: bool = False, allowed_tools: set = None):
        self.hub = hub
        self.allow_mutations = bool(allow_mutations)
        self.allowed_tools = {str(x).strip() for x in allowed_tools} if allowed_tools is not None else None
        self._tool_map = {t["name"]: t for t in MCP_TOOLS_SPEC}
        self.stats = {"requests": 0, "tool_calls": 0, "blocked_d8": 0, "errors": 0}

    def _ok(self, req_id, result: dict) -> dict:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    def _err(self, req_id, code: int, message: str) -> dict:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": int(code), "message": str(message)}}

    def handle_request(self, req: dict):
        """Processa uma mensagem JSON-RPC 2.0 MCP e retorna dict de resposta (ou None para notificacoes)."""
        if not isinstance(req, dict) or req.get("jsonrpc") != "2.0":
            self.stats["errors"] += 1
            return self._err(None, -32600, "Invalid Request: esperado objeto JSON-RPC 2.0")
        self.stats["requests"] += 1
        req_id = req.get("id")
        method = str(req.get("method", "")).strip()
        params = req.get("params") if isinstance(req.get("params"), dict) else {}

        # Notificacoes sem id nao exigem resposta
        if method.startswith("notifications/"):
            return None

        if method == "initialize":
            return self._ok(req_id, {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {"listChanged": False},
                    "resources": {"subscribe": False, "listChanged": False},
                    "prompts": {"listChanged": False},
                },
                "serverInfo": {
                    "name": "onix-os-mcp-kernel",
                    "version": __version__,
                    "zero_trust": True,
                    "time_travel": True,
                    "tools_count": len(MCP_TOOLS_SPEC),
                    "allow_mutations": self.allow_mutations,
                },
            })

        if method == "ping":
            return self._ok(req_id, {})

        if method == "tools/list":
            tools = [
                {"name": t["name"], "description": t["description"], "inputSchema": t["inputSchema"]}
                for t in MCP_TOOLS_SPEC
                if self.allowed_tools is None or t["name"] in self.allowed_tools
            ]
            return self._ok(req_id, {"tools": tools})

        if method == "tools/call":
            return self._handle_tool_call(req_id, params)

        if method == "resources/list":
            resources = [
                {"uri": uri, "name": name, "description": desc, "mimeType": "text/plain"}
                for uri, name, desc in MCP_RESOURCES_SPEC
            ]
            return self._ok(req_id, {"resources": resources})

        if method == "resources/templates/list":
            return self._ok(req_id, {
                "resourceTemplates": [
                    {
                        "uriTemplate": "onix:///onix/{node}",
                        "name": "Onix Plan 9 Virtual Node",
                        "description": "Le qualquer no virtual Plan 9 9P do kernel Onix OS",
                        "mimeType": "text/plain",
                    }
                ]
            })

        if method == "resources/read":
            uri = str(params.get("uri", "")).strip()
            if not uri.startswith("onix:///"):
                return self._err(req_id, -32602, "URI invalida (esperado onix:///onix/...)")
            vpath = "/" + uri[len("onix:///") :].lstrip("/")
            vfs = Plan9VirtualFS(config=self.hub.config, router_ref=self.hub.router)
            try:
                content = vfs.read(vpath)
            except PermissionError as exc:
                return self._err(req_id, -32602, str(exc))
            return self._ok(req_id, {
                "contents": [{"uri": uri, "mimeType": "text/plain", "text": content}]
            })

        if method == "prompts/list":
            prompts = [
                {"name": name, "description": meta["description"], "arguments": []}
                for name, meta in sorted(PROMPT_TEMPLATES.items())
            ]
            return self._ok(req_id, {"prompts": prompts})

        if method == "prompts/get":
            pname = str(params.get("name", "")).strip()
            if pname not in PROMPT_TEMPLATES:
                return self._err(req_id, -32602, "Prompt desconhecido: %s" % pname)
            meta = PROMPT_TEMPLATES[pname]
            return self._ok(req_id, {
                "description": meta["description"],
                "messages": [
                    {"role": "user", "content": {"type": "text", "text": "@" + pname}}
                ],
            })

        return self._err(req_id, -32601, "Method not found: %s" % method)

    def _handle_tool_call(self, req_id, params: dict) -> dict:
        tname = str(params.get("name", "")).strip()
        args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        spec = self._tool_map.get(tname)
        if spec is None or (self.allowed_tools is not None and tname not in self.allowed_tools):
            self.stats["errors"] += 1
            return self._err(req_id, -32602, "Ferramenta MCP desconhecida ou nao autorizada: %s" % tname)
        self.stats["tool_calls"] += 1

        # Validacao estrita contra o inputSchema declarado (previne TypeError por kwargs inesperados)
        schema = spec.get("inputSchema") or {}
        req_keys = schema.get("required") or []
        allowed_props = set((schema.get("properties") or {}).keys())
        missing = [k for k in req_keys if k not in args or args[k] is None or (isinstance(args[k], str) and not args[k].strip())]
        if missing:
            self.stats["errors"] += 1
            return self._err(req_id, -32602, "Parametro(s) obrigatorio(s) ausente(s) em %s: %s" % (tname, ", ".join(missing)))
        clean_args = {k: v for k, v in args.items() if k in allowed_props}
        if tname == "onix_sovereign_doc_guard" and not (
            str(clean_args.get("path") or "").strip() or str(clean_args.get("text") or "").strip()
        ):
            self.stats["errors"] += 1
            return self._err(req_id, -32602, "Parametro obrigatorio ausente em %s: informe 'path' ou 'text'" % tname)

        # Varredura D8 de ciber-imunidade nos argumentos (exceto ferramentas de analise/guarda/stream com D8 proprio)
        if tname not in (
            "onix_secops_yara",
            "onix_secops_hash_id",
            "onix_dlp_redact",
            "onix_sigma_scan",
            "onix_sovereign_doc_guard",
            "onix_v7_cognitive_ask",
        ):
            joined = " ".join(str(v) for v in clean_args.values())
            d8 = scan_d8_cyber_immunity(joined)
            if d8["threats_count"] > 0:
                self.stats["blocked_d8"] += 1
                ips = getattr(self.hub.router, "active_defense", None)
                if ips is not None:
                    ips.record_incident(
                        "mcp_d8_attack",
                        "CRITICAL" if d8["risk_level"] == "CRITICO" else "HIGH",
                        "%s -> %s" % (tname, ", ".join(d8["threats"])),
                        source="mcp",
                        event_bus=getattr(self.hub.router, "event_bus", None),
                    )
                return self._ok(req_id, {
                    "isError": True,
                    "content": [{
                        "type": "text",
                        "text": "[NEGADO-D8] Padrao suspeito bloqueado em chamada MCP (%s)." % ", ".join(d8["threats"]),
                    }],
                })

        if spec["agent"] == "_dlp":
            from onixos.brain.knowledge_graph import redact_pii_and_secrets

            dlp_res = redact_pii_and_secrets(str(clean_args.get("text", "")))
            return self._ok(req_id, {
                "isError": False,
                "content": [{"type": "text", "text": json.dumps(dlp_res, ensure_ascii=False)}],
            })

        if spec["agent"] == "_brain":
            q = str(clean_args.get("query", "")).strip()
            it = self.hub.core.interpret("pensar " + q)
            return self._ok(req_id, {
                "isError": False,
                "content": [{"type": "text", "text": it.reply or "(sem resposta)"}],
            })

        act = Action(spec["agent"], spec["verb"], clean_args, description="mcp:" + tname)
        confirm_cb = (lambda _a: True) if self.allow_mutations else (lambda _a: False)
        out = self.hub.router.execute(Intent("mcp:" + tname, "", [act]), confirm_fn=confirm_cb)
        is_err = any(
            tok in out
            for tok in (
                "[ERRO]", "[NEGADO]", "[NEGADO-", "[CANCELADO]",
                "[ISOLADO]", "[LOCKDOWN-IPS]", "[LOCKDOWN-RANSOMWARE]", "[QUARENTENA-IPS]",
            )
        )
        return self._ok(req_id, {
            "isError": is_err,
            "content": [{"type": "text", "text": out}],
        })

    def serve_stdio(self, in_stream=None, out_stream=None) -> int:
        """Loop JSON-RPC 2.0 linha-a-linha sobre stdin/stdout (transporte padrao MCP)."""
        inp = in_stream or sys.stdin
        out = out_stream or sys.stdout
        for raw_line in inp:
            line = raw_line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except json.JSONDecodeError:
                resp = self._err(None, -32700, "Parse error: JSON invalido")
            else:
                resp = self.handle_request(req)
            if resp is not None:
                out.write(json.dumps(resp, ensure_ascii=False) + "\n")
                out.flush()
        return 0


def format_mcp_status(allow_mutations: bool = False) -> str:
    cfg_snippet = json.dumps(
        {
            "mcpServers": {
                "onix-os": {
                    "command": "python3",
                    "args": ["main.py", "--mcp"],
                }
            }
        },
        indent=2,
    )
    return "\n".join([
        "=== Onix OS v%s - Servidor & Sandbox MCP Nativo (JSON-RPC 2.0) ===" % __version__,
        "  Protocolo       : MCP %s (stdio + HTTP loopback POST /mcp)" % MCP_PROTOCOL_VERSION,
        "  Ferramentas     : %d ferramentas Zero-Trust expostas (D8 + File Jail + Pledge + Time-Travel)" % len(MCP_TOOLS_SPEC),
        "  Recursos 9P     : %d recursos (onix:///onix/*)" % len(MCP_RESOURCES_SPEC),
        "  Prompts         : %d planos multi-acao (@*)" % len(PROMPT_TEMPLATES),
        "  Mutacoes MCP    : %s (use --mcp-allow-write para ativar escrita com Time-Travel Undo)"
        % ("ATIVAS (com Undo)" if allow_mutations else "SOMENTE-LEITURA (padrao seguro)"),
        "  Snippet Cliente (Claude Desktop / Cursor / VS Code):",
        cfg_snippet,
    ])
