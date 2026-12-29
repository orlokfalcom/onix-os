"""Motor Pledge & Unveil + Capsicum (inspirado em openbsd/src e freebsd/freebsd-src).

Caracteristicas (100% stdlib, zero dependencias):
- pledge(promises): restricao estritamente MONOTONICA de operacoes permitidas.
  Uma vez descartada uma promessa, ela JAMAIS pode ser readquirida na sessao.
- unveil(path, perms): restringe visibilidade do filesystem a caminhos especificos
  com modos r/w/x/c. Apos unveil_lock() (equivalente a unveil(NULL, NULL)),
  nenhuma nova rota pode ser revelada.
"""

import os

ALL_PROMISES = frozenset({
    "stdio",
    "rpath",
    "wpath",
    "cpath",
    "inet",
    "proc",
    "secops",
    "vault",
    "office",
    "exec",
})

DOMAIN_DEFAULT_PROMISES = {
    "work": frozenset({"stdio", "rpath", "wpath", "cpath", "inet", "proc", "secops", "vault", "office", "exec"}),
    "vault": frozenset({"stdio", "rpath", "wpath", "cpath", "vault", "office"}),
    "untrusted": frozenset({"stdio", "rpath"}),
    "soc": frozenset({"stdio", "rpath", "inet", "proc", "secops"}),
    "gaming": frozenset({"stdio", "rpath", "wpath", "proc", "exec"}),
}

VERB_PROMISE_MAP = {
    "list": "rpath",
    "read": "rpath",
    "stat": "rpath",
    "search": "rpath",
    "meta_query": "rpath",
    "rg_search": "rpath",
    "file_triage": "rpath",
    "yara_scan": "rpath",
    "plan9_read": "stdio",
    "write": "wpath",
    "mkdir": "cpath",
    "copy": "wpath",
    "move": "wpath",
    "fim_baseline": "wpath",
    "canary_deploy": "wpath",
    "export_html_report": "wpath",
    "new_doc": "wpath",
    "export_docx": "wpath",
    "export_xlsx": "wpath",
    "new_deck": "wpath",
    "export_deck_html": "wpath",
    "export_pptx": "wpath",
    "export_pdf": "wpath",
    "export_typst": "wpath",
    "time_rollback": "wpath",
    "time_burst_rollback": "wpath",
    "branch_create": "wpath",
    "branch_stage": "wpath",
    "branch_merge": "wpath",
    "branch_discard": "wpath",
    "open": "exec",
    "install_app": "exec",
    "seal": "vault",
    "unseal": "vault",
    "shamir_split": "vault",
    "shamir_recover": "vault",
    "sync_export": "vault",
    "sync_import": "vault",
    "local_ports": "secops",
    "http_audit": "inet",
    "tls_audit": "inet",
    "interfaces": "inet",
    "routes": "inet",
    "dns_check": "inet",
}


class PledgeUnveilGuard:
    """Guarda de confinamento estilo OpenBSD pledge(2)/unveil(2) + FreeBSD Capsicum."""

    def __init__(self, domain: str = "work"):
        dom = str(domain or "work").strip().lower()
        self.domain = dom if dom in DOMAIN_DEFAULT_PROMISES else "work"
        self._promises = set(DOMAIN_DEFAULT_PROMISES[self.domain])
        self._unveil_rules = {}
        self._unveil_locked = False
        self._capsicum_mode = False
        self._violations = 0

    @property
    def promises(self) -> frozenset:
        return frozenset(self._promises)

    @property
    def unveil_locked(self) -> bool:
        return self._unveil_locked

    @property
    def capsicum_mode(self) -> bool:
        return self._capsicum_mode

    def pledge(self, new_promises) -> frozenset:
        """Restringe promessas de forma estritamente monotonica (como pledge(2))."""
        if isinstance(new_promises, str):
            req = {p.strip().lower() for p in new_promises.split() if p.strip()}
        else:
            req = {str(p).strip().lower() for p in new_promises if str(p).strip()}

        unknown = req - ALL_PROMISES
        if unknown:
            raise ValueError("promessa pledge desconhecida: %s" % ", ".join(sorted(unknown)))
        widened = req - self._promises
        if widened:
            self._violations += 1
            raise PermissionError(
                "violacao pledge(2): tentativa de ampliar promessas ja descartadas (%s)"
                % ", ".join(sorted(widened))
            )
        self._promises = set(req)
        return self.promises

    def enter_capsicum_mode(self) -> None:
        """Ativa capability mode estilo FreeBSD cap_enter(): bloqueia novas rotas globais e exec."""
        self._capsicum_mode = True
        self._unveil_locked = True
        self._promises.discard("exec")
        self._promises.discard("inet")

    def unveil(self, path: str, perms: str = "r") -> None:
        """Revela um caminho especifico com permissoes r/w/x/c antes de lock()."""
        if self._unveil_locked:
            self._violations += 1
            raise PermissionError("violacao unveil(2): tabela de caminhos ja selada por unveil_lock()")
        norm_perms = "".join(sorted(set(c for c in str(perms or "r").lower() if c in "rwxc")))
        if not norm_perms:
            raise ValueError("permissoes unveil invalidas (use combinacao de r, w, x, c)")
        real_p = os.path.realpath(os.path.expanduser(str(path)))
        self._unveil_rules[real_p] = norm_perms

    def unveil_lock(self) -> None:
        """Sela permanentemente a tabela unveil (equivalente a unveil(NULL, NULL))."""
        self._unveil_locked = True

    def check_action(self, agent: str, verb: str) -> tuple:
        """Verifica se (agent, verb) satisfaz as promessas ativas do pledge."""
        req = VERB_PROMISE_MAP.get(str(verb or "").strip().lower(), "stdio")
        if req not in self._promises:
            self._violations += 1
            return False, "[NEGADO] pledge(2) bloqueou %s.%s (promessa '%s' ausente)" % (agent, verb, req)
        return True, "ok (promessa=%s)" % req

    def check_path(self, target_path: str, mode: str = "r") -> tuple:
        """Verifica acesso a caminho contra regras unveil(2)."""
        if not self._unveil_rules:
            if self._unveil_locked:
                self._violations += 1
                return False, "[NEGADO] unveil(2) selado sem caminhos liberados: %s" % target_path
            return True, "unveil aberto (nenhuma regra aplicada)"
        real_t = os.path.realpath(os.path.expanduser(str(target_path)))
        need = set(c for c in str(mode or "r").lower() if c in "rwxc") or {"r"}
        best_match = None
        best_len = -1
        for root, perms in self._unveil_rules.items():
            try:
                if os.path.commonpath([root, real_t]) == root and len(root) > best_len:
                    best_match = perms
                    best_len = len(root)
            except ValueError:
                continue
        if best_match is None:
            self._violations += 1
            return False, "[NEGADO] unveil(2) ocultou caminho fora da whitelist: %s" % target_path
        if not need.issubset(set(best_match)):
            self._violations += 1
            return False, "[NEGADO] unveil(2) negou modo '%s' em %s (permitido='%s')" % (
                "".join(sorted(need)), target_path, best_match
            )
        return True, "unveil permitido (%s)" % best_match

    def summary(self) -> str:
        return (
            "PledgeUnveilGuard (OpenBSD/FreeBSD): dom=%s | promises=[%s] | "
            "unveil_regras=%d | locked=%s | capsicum=%s | violacoes=%d"
            % (
                self.domain,
                ",".join(sorted(self._promises)),
                len(self._unveil_rules),
                "SIM" if self._unveil_locked else "NAO",
                "ATIVO" if self._capsicum_mode else "OFF",
                self._violations,
            )
        )
