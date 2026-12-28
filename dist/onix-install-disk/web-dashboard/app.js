(() => {
  const tokenMeta = document.querySelector('meta[name="onix-token"]');
  const TOKEN = tokenMeta ? tokenMeta.getAttribute('content') : '';

  const outEl = document.getElementById('console-output');
  const formEl = document.getElementById('cmd-form');
  const inputEl = document.getElementById('cmd-input');
  const modeEl = document.getElementById('sel-mode');
  const dryEl = document.getElementById('chk-dryrun');

  function append(text) {
    outEl.textContent += text;
    outEl.scrollTop = outEl.scrollHeight;
  }

  async function refreshReport() {
    try {
      const res = await fetch('/api/report', {
        headers: { 'X-Onix-Token': TOKEN },
      });
      const data = await res.json();
      if (!data.ok || !data.report) return;
      const r = data.report;

      document.getElementById('badge-version').textContent = `v${r.version || '1.0.0'}`;

      const auditOk = Boolean(r.audit && r.audit.chain_ok);
      const auditBadge = document.getElementById('badge-audit');
      auditBadge.textContent = auditOk
        ? `SHA-256: OK (${r.audit.total_events})`
        : 'SHA-256: ALERTA';
      auditBadge.className = `badge ${auditOk ? 'badge-ok' : 'badge-warn'}`;

      document.getElementById('kpi-score').textContent = `${r.posture_score_pct ?? 0}%`;
      document.getElementById('kpi-score-sub').textContent =
        `${r.hardening_passed}/${r.hardening_total} controles defensivos OK`;

      document.getElementById('kpi-audit').textContent = auditOk ? 'ÍNTEGRA' : 'ALERTA';
      document.getElementById('kpi-audit-sub').textContent =
        `${r.audit?.total_events ?? 0} evento(s) encadeados`;

      document.getElementById('kpi-agents').textContent = `${r.agents_count} agentes`;
      document.getElementById('kpi-agents-sub').textContent =
        `${r.closed_verbs_count} verbos fechados | ${r.denied_verbs?.length ?? 0} bloqueados`;

      const ne = r.native_engines || {};
      const activeList = ['Python'];
      if (ne.rust_active) activeList.push('Rust');
      if (ne.c_active) activeList.push('C11');
      if (ne.csharp_active) activeList.push('C#');
      document.getElementById('badge-native').textContent = `MOTORES: ${activeList.join(' + ')}`;
      const wp = r.windows_native_posture;
      const fwOk = wp && wp.firewall_private === 1 && wp.firewall_public === 1;
      document.getElementById('kpi-native').textContent = wp ? `${wp.score}/${wp.max_score}` : activeList.join('+');
      document.getElementById('kpi-native-sub').textContent = wp
        ? `C# WinGuard: UAC=${wp.uac_enabled ? 'ON' : 'OFF'} | FW=${fwOk ? 'ON' : 'OFF'}`
        : 'Rust/C11 FFI + fallback stdlib';
    } catch (err) {
      append(`[ERRO] Falha ao atualizar telemetria: ${err.message}\n`);
    }
  }

  async function runCommand(command) {
    const cmd = String(command || '').trim();
    if (!cmd) return;
    append(`\nonix> ${cmd}${dryEl.checked ? '  [DRY-RUN]' : ''}\n`);
    try {
      const res = await fetch('/api/exec', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Onix-Token': TOKEN,
        },
        body: JSON.stringify({
          command: cmd,
          mode: modeEl.value,
          dryRun: dryEl.checked,
        }),
      });
      const data = await res.json();
      if (data.reply && data.actions && data.actions.length > 0) {
        append(`${data.reply}\n`);
      }
      append(`${data.output || data.error || '(sem saida)'}\n`);
      if (typeof data.elapsed_ms === 'number') {
        append(`--- concluido em ${data.elapsed_ms} ms | auditoria SHA-256: ${data.audit_chain_ok ? 'OK' : 'ALERTA'} ---\n`);
      }
      refreshReport();
    } catch (err) {
      append(`[ERRO] ${err.message}\n`);
    }
  }

  const cmdHistory = [];
  let histPos = -1;

  formEl.addEventListener('submit', (e) => {
    e.preventDefault();
    const cmd = inputEl.value.trim();
    inputEl.value = '';
    if (cmd && !/^(senha|password)\b/i.test(cmd)) {
      cmdHistory.push(cmd);
      if (cmdHistory.length > 100) cmdHistory.shift();
    }
    histPos = cmdHistory.length;
    runCommand(cmd);
  });

  inputEl.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowUp' && cmdHistory.length > 0) {
      e.preventDefault();
      histPos = Math.max(0, histPos - 1);
      inputEl.value = cmdHistory[histPos] || '';
    } else if (e.key === 'ArrowDown' && cmdHistory.length > 0) {
      e.preventDefault();
      histPos = Math.min(cmdHistory.length, histPos + 1);
      inputEl.value = cmdHistory[histPos] || '';
    }
  });

  document.querySelectorAll('.dock-btn').forEach((btn) => {
    btn.addEventListener('click', () => runCommand(btn.dataset.cmd));
  });

  document.getElementById('btn-refresh').addEventListener('click', refreshReport);
  document.getElementById('btn-clear').addEventListener('click', () => {
    outEl.textContent = '';
  });

  append(
    '============================================================\n' +
    '  ONIX OS v1.0.0 — Executive Web Security HUD (Zero-Trust)\n' +
    '  Gateway local em 127.0.0.1 com token efemero e CSP estrita.\n' +
    '============================================================\n'
  );
  refreshReport();
})();
