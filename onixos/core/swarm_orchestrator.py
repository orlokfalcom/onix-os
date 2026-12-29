"""ZeroTrustSwarm - Orquestrador Multi-Agente Local sob Capabilities seL4 (100% stdlib).

Coordena 3 papeis isolados no mesmo pipeline seguro:
  1. Auditor (somente-leitura, dominio 'soc' / papel 'auditor'): diagnostica o alvo;
  2. Planejador (dry-run obrigatorio): simula o plano e emite acoes propostas;
  3. Executor (capability seL4 atenuada de 1 uso + confirmacao s/N + Time-Travel):
     aplica somente se aprovado pelo operador humano.
"""

from onixos.core.intent import Action, Intent
from onixos.core.router import Router
from onixos.security.permissions import PermissionPolicy
from onixos.security.standards_2026 import SpiffeIdentityAuthority


class ZeroTrustSwarm:
    """Pipeline Multi-Agente Zero-Trust: Auditor -> Planejador (Dry-Run) -> Executor (SPIFFE SVID + seL4 + s/N)."""

    def __init__(self, hub):
        self.hub = hub
        self.spiffe = SpiffeIdentityAuthority(trust_domain="onix.local")

    def run_mission(
        self,
        goal: str,
        audit_actions: list,
        exec_actions: list,
        confirm_fn=None,
        resource_prefix: str = "",
    ) -> dict:
        svids = {
            "auditor": self.spiffe.issue_svid("swarm-auditor", domain="soc", audience="onix-swarm"),
            "planner": self.spiffe.issue_svid("swarm-planner", domain=self.hub.policy.domain, audience="onix-swarm"),
            "executor": self.spiffe.issue_svid("swarm-executor", domain=self.hub.policy.domain, audience="onix-swarm"),
        }
        svid_ok = all(self.spiffe.verify_svid(v["jwt_svid"], expected_audience="onix-swarm")[0] for v in svids.values())
        if not svid_ok:
            raise PermissionError("[NEGADO] Falha na verificacao de identidade SPIFFE JWT-SVID do Swarm")

        # 1) Fase Auditor (estritamente somente-leitura, papel auditor)
        auditor_router = Router(
            self.hub.router.agents,
            policy=PermissionPolicy(domain="soc", role="auditor"),
            dry_run=False,
            audit_log=self.hub.audit_log,
            time_travel=None,
        )
        audit_out = auditor_router.execute(Intent("swarm:audit:" + goal, "", list(audit_actions or [])))

        # 2) Fase Planejador (dry-run estrito, zero mutacoes)
        planner_router = Router(
            self.hub.router.agents,
            policy=self.hub.policy,
            dry_run=True,
            audit_log=self.hub.audit_log,
            time_travel=None,
        )
        plan_out = planner_router.execute(Intent("swarm:plan:" + goal, "", list(exec_actions or [])))

        # 3) Fase Executor (emite capability seL4 de 1 uso por acao + exige confirmacao s/N)
        wrapped_exec = []
        cap_ids = []
        for act in (exec_actions or []):
            cap = self.hub.router.cap_broker.mint(
                agent=act.agent,
                verb=act.verb,
                resource_prefix=resource_prefix,
                ttl_seconds=60,
                max_uses=1,
            )
            cap_ids.append(cap["id"])
            args_c = dict(act.args or {})
            args_c["_cap_token"] = cap
            wrapped_exec.append(
                Action(act.agent, act.verb, args_c, requires_confirm=True, description="swarm:" + (act.description or act.verb))
            )

        exec_out = self.hub.router.execute(
            Intent("swarm:exec:" + goal, "", wrapped_exec),
            confirm_fn=confirm_fn,
        )
        # Revoga quaisquer capabilities nao consumidas apos o fim da missao
        for cid in cap_ids:
            self.hub.router.cap_broker.revoke(cid)

        return {
            "goal": str(goal),
            "audit_output": audit_out,
            "plan_output": plan_out,
            "exec_output": exec_out,
            "caps_issued": len(cap_ids),
            "spiffe_svids": {k: v["spiffe_id"] for k, v in svids.items()},
            "ok": not any(tok in exec_out for tok in ("[ERRO]", "[NEGADO]", "[CANCELADO]", "[LOCKDOWN-IPS]")),
        }
