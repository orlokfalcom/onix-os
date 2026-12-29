"""Firewall Aplicacional Interativo L7 (estilo Little Snitch / OpenSnitch, 100% stdlib).

Controla conexoes de saida por aplicativo/processo, destino e porta, com
kill-switch automatico nos dominios 'vault' e 'untrusted'.
"""

import json
import os
import tempfile

from onixos.core.logging_core import log_recoverable


class FirewallL7Engine:
    """Motor persistente de regras L7 por processo com gravacao atomica."""

    def __init__(self, path: str = ".onix_fw_l7.json"):
        self.path = os.path.abspath(os.path.expanduser(path))

    def _load(self) -> dict:
        if not os.path.isfile(self.path):
            return {
                "schema": "onix-fw-l7/1.0",
                "default_action": "deny",
                "rules": [
                    {"app": "onix.office", "dest": "*", "port": "*", "action": "deny"},
                    {"app": "onix.vault", "dest": "*", "port": "*", "action": "deny"},
                    {"app": "org.mozilla.firefox", "dest": "*", "port": "443", "action": "allow"},
                ],
            }
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict) and isinstance(data.get("rules"), list):
                return data
        except Exception as exc:
            log_recoverable("firewall_l7", "falha ao carregar regras L7", exc)
        return {"schema": "onix-fw-l7/1.0", "default_action": "deny", "rules": []}

    def _save(self, payload: dict) -> None:
        parent = os.path.dirname(self.path) or "."
        os.makedirs(parent, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".onix_fw_", dir=parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2, sort_keys=True)
                fh.write("\n")
                fh.flush()
                try:
                    os.fsync(fh.fileno())
                except OSError:
                    pass
            os.replace(tmp, self.path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def list_rules(self) -> list:
        return list(self._load().get("rules", []))

    def set_rule(self, app: str, action: str, dest: str = "*", port: str = "*") -> dict:
        app_n = str(app or "").strip().lower()
        act = str(action or "").strip().lower()
        if not app_n:
            raise ValueError("nome do aplicativo obrigatorio")
        if act not in ("allow", "deny"):
            raise ValueError("acao L7 invalida: use 'allow' ou 'deny'")
        dest_s = str(dest or "*").strip()
        port_s = str(port or "*").strip()
        data = self._load()
        rules = [
            r for r in data["rules"]
            if not (str(r.get("app", "")).lower() == app_n and str(r.get("dest", "*")) == dest_s and str(r.get("port", "*")) == port_s)
        ]
        new_rule = {"app": app_n, "dest": dest_s, "port": port_s, "action": act}
        rules.append(new_rule)
        data["rules"] = rules
        self._save(data)
        return new_rule

    def evaluate(self, app: str, dest: str = "*", port: str = "443", domain: str = "work") -> tuple:
        """Avalia se conexao de saida e permitida. Retorna (permitido, motivo)."""
        dom = str(domain or "work").strip().lower()
        if dom in ("vault", "untrusted"):
            return False, "kill-switch ativo no dominio '%s' (rede bloqueada)" % dom
        app_n = str(app or "").strip().lower()
        dest_s = str(dest or "*").strip()
        port_s = str(port or "*").strip()
        data = self._load()
        for r in reversed(data.get("rules", [])):
            if str(r.get("app", "")).lower() not in (app_n, "*"):
                continue
            if str(r.get("dest", "*")) not in (dest_s, "*"):
                continue
            if str(r.get("port", "*")) not in (port_s, "*"):
                continue
            allowed = str(r.get("action", "deny")).lower() == "allow"
            return allowed, "regra L7 (%s -> %s:%s = %s)" % (r["app"], r["dest"], r["port"], r["action"].upper())
        return False, "politica padrao L7 = DENY (negar por padrao)"
