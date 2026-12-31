(() => {
  const tokenMeta = document.querySelector('meta[name="onix-token"]');
  const TOKEN = tokenMeta ? tokenMeta.getAttribute('content') : '';

  const outEl = document.getElementById('console-output');
  const formEl = document.getElementById('cmd-form');
  const inputEl = document.getElementById('cmd-input');
  const modeEl = document.getElementById('sel-mode');
  const domainEl = document.getElementById('sel-domain');
  const roleEl = document.getElementById('sel-role');
  const dryEl = document.getElementById('chk-dryrun');
  const pulseEl = document.getElementById('core-pulse');
  const clockEl = document.getElementById('island-clock');

  const CIRC = 2 * Math.PI * 26;
  const latencyHistory = [];

  function updateLatencySpark(ms) {
    const line = document.getElementById('latency-line');
    if (!line || typeof ms !== 'number') return;
    latencyHistory.push(Math.max(1, ms));
    if (latencyHistory.length > 20) latencyHistory.shift();
    const maxV = Math.max(50, ...latencyHistory);
    const pts = latencyHistory.map((v, idx) => {
      const x = latencyHistory.length === 1 ? 55 : 3 + (idx / (latencyHistory.length - 1)) * 104;
      const y = 21 - Math.min(18, (v / maxV) * 18);
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    });
    line.setAttribute('points', pts.join(' '));
  }

  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('/sw.js').catch(() => {});
  }

  function setRing(id, pct) {
    const el = document.getElementById(id);
    if (!el) return;
    const clamped = Math.max(0, Math.min(100, Number(pct) || 0));
    el.style.strokeDashoffset = String(CIRC * (1 - clamped / 100));
  }

  function append(text) {
    outEl.textContent += text;
    outEl.scrollTop = outEl.scrollHeight;
  }

  function tickClock() {
    if (clockEl) {
      const d = new Date();
      clockEl.textContent = d.toLocaleTimeString('pt-BR', { hour12: false });
    }
  }
  tickClock();
  setInterval(tickClock, 1000);

  if (domainEl) {
    domainEl.dataset.dom = domainEl.value;
    domainEl.addEventListener('change', () => {
      domainEl.dataset.dom = domainEl.value;
      append(`\n[DOMINIO] Alternado para '${domainEl.value.toUpperCase()}' (politica Qubes/OpenBSD aplicada aos proximos comandos).\n`);
    });
  }

  if (roleEl) {
    roleEl.addEventListener('change', () => {
      append(`\n[RBAC] Papel alterado para '${roleEl.value.toUpperCase()}' nos proximos comandos.\n`);
    });
  }

  async function refreshReport() {
    try {
      const [res, hubRes, ipsRes, compRes, mitreRes] = await Promise.all([
        fetch('/api/report', { headers: { 'X-Onix-Token': TOKEN } }),
        fetch('/api/hub', { headers: { 'X-Onix-Token': TOKEN } }).catch(() => null),
        fetch('/api/ips', { headers: { 'X-Onix-Token': TOKEN } }).catch(() => null),
        fetch('/api/compliance', { headers: { 'X-Onix-Token': TOKEN } }).catch(() => null),
        fetch('/api/mitre', { headers: { 'X-Onix-Token': TOKEN } }).catch(() => null),
      ]);
      const data = await res.json();
      let compGrade = '';
      if (compRes && compRes.ok) {
        const cdata = await compRes.json().catch(() => null);
        if (cdata && cdata.ok && cdata.compliance) {
          compGrade = `${cdata.compliance.overall_score_pct}%/${cdata.compliance.grade}`;
        }
      }
      let mitreTag = '';
      if (mitreRes && mitreRes.ok) {
        const mdata = await mitreRes.json().catch(() => null);
        if (mdata && mdata.ok && mdata.mitre) {
          mitreTag = `MITRE ${mdata.mitre.techniques_covered}T`;
        }
      }
      if (ipsRes && ipsRes.ok) {
        const idata = await ipsRes.json().catch(() => null);
        const dEl = document.getElementById('badge-defcon');
        if (dEl && idata && idata.ok) {
          const suffix = mitreTag ? ` | ${mitreTag}` : '';
          dEl.textContent = idata.lockdown ? `DEFCON 1 (LOCKDOWN)${suffix}` : `DEFCON ${idata.defcon}${suffix}`;
          dEl.className = `pill ${idata.defcon <= 2 || idata.lockdown ? 'pill-warn' : 'pill-ok'}`;
        }
      }
      if (hubRes && hubRes.ok) {
        const hdata = await hubRes.json().catch(() => null);
        const h = hdata && hdata.ok ? hdata.hub : null;
        const bEl = document.getElementById('badge-brain');
        if (bEl && h && h.subsystems) {
          const br = h.subsystems.brain_16d || {};
          const rs = h.subsystems.resources || {};
          const cSuffix = compGrade ? ` | ${compGrade}` : '';
          bEl.textContent = `16D/${br.layers || 512}L | RAM ${rs.ram_pct ?? '--'}% | DSK ${rs.disk_pct ?? '--'}%${cSuffix}`;
        }
      }
      if (!data.ok || !data.report) return;
      const r = data.report;

      document.getElementById('badge-version').textContent = `v${r.version || '1.0.0'}`;

      const auditOk = Boolean(r.audit && r.audit.chain_ok);
      const auditBadge = document.getElementById('badge-audit');
      auditBadge.textContent = auditOk
        ? `SHA-256: OK (${r.audit.total_events})`
        : 'SHA-256: ALERTA';
      auditBadge.className = `pill ${auditOk ? 'pill-ok' : 'pill-warn'}`;

      const score = r.posture_score_pct ?? 0;
      document.getElementById('kpi-score').textContent = `${score}%`;
      document.getElementById('kpi-score-sub').textContent =
        `${r.hardening_passed}/${r.hardening_total} controles defensivos ativos`;
      setRing('ring-score', score);

      document.getElementById('kpi-audit').textContent = auditOk ? 'OK' : 'ALRT';
      document.getElementById('kpi-audit-sub').textContent =
        `${r.audit?.total_events ?? 0} evento(s) encadeados`;
      setRing('ring-audit', auditOk ? 100 : 25);

      document.getElementById('kpi-agents').textContent = `${r.agents_count}`;
      document.getElementById('kpi-agents-sub').textContent =
        `${r.closed_verbs_count} verbos fechados | ${r.denied_verbs?.length ?? 0} bloqueados`;
      setRing('ring-agents', Math.min(100, (r.agents_count || 0) * 10));

      const ne = r.native_engines || {};
      const activeList = ['Python'];
      if (ne.rust_active) activeList.push('Rust');
      if (ne.c_active) activeList.push('C11');
      if (ne.csharp_active) activeList.push('C#');
      document.getElementById('badge-native').textContent = `MOTORES: ${activeList.join(' + ')}`;
      const wp = r.windows_native_posture;
      const fwOk = wp && wp.firewall_private === 1 && wp.firewall_public === 1;
      document.getElementById('kpi-native').textContent = wp ? `${wp.score}/${wp.max_score}` : `${activeList.length}x`;
      document.getElementById('kpi-native-sub').textContent = wp
        ? `C# WinGuard: UAC=${wp.uac_enabled ? 'ON' : 'OFF'} | FW=${fwOk ? 'ON' : 'OFF'}`
        : 'Rust/C11 FFI + fallback stdlib';
      setRing('ring-native', wp && wp.max_score ? (wp.score / wp.max_score) * 100 : activeList.length * 25);
    } catch (err) {
      append(`[ERRO] Falha ao atualizar telemetria: ${err.message}\n`);
    }
  }

  async function runCommand(command) {
    const cmd = String(command || '').trim();
    if (!cmd) return;
    const dom = domainEl ? domainEl.value : 'work';
    const role = roleEl ? roleEl.value : 'operator';
    if (pulseEl) pulseEl.classList.add('busy');
    append(`\nonix[${role}@${dom}]> ${cmd}${dryEl.checked ? '  [DRY-RUN]' : ''}\n`);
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
          domain: dom,
          role: role,
          dryRun: dryEl.checked,
        }),
      });
      const data = await res.json();
      if (data.reply && data.actions && data.actions.length > 0) {
        append(`${data.reply}\n`);
      }
      append(`${data.output || data.error || '(sem saida)'}\n`);
      if (typeof data.elapsed_ms === 'number') {
        updateLatencySpark(data.elapsed_ms);
        append(`--- concluido em ${data.elapsed_ms} ms | role=${data.role || role} dom=${data.security_domain || dom} | SHA-256: ${data.audit_chain_ok ? 'OK' : 'ALERTA'} ---\n`);
      }
      refreshReport();
    } catch (err) {
      append(`[ERRO] ${err.message}\n`);
    } finally {
      if (pulseEl) pulseEl.classList.remove('busy');
    }
  }

  // Command History
  const cmdHistory = [];
  let histPos = -1;

  function isSensitiveCmd(line) {
    return String(line || '').split(';').some((seg) => {
      const toks = seg.trim().toLowerCase().split(/\s+/).filter(Boolean);
      if (!toks.length) return false;
      if (toks[0] === 'senha' || toks[0] === 'password') return true;
      if ((toks[0] === 'cofre' || toks[0] === 'vault') && toks[1] && ['selar', 'seal', 'abrir', 'unseal'].includes(toks[1])) return true;
      if (toks[0] === 'sync' && toks[1] && ['exportar', 'export', 'importar', 'import'].includes(toks[1])) return true;
      return false;
    });
  }

  formEl.addEventListener('submit', (e) => {
    e.preventDefault();
    const cmd = inputEl.value.trim();
    inputEl.value = '';
    if (cmd && !isSensitiveCmd(cmd)) {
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

  document.querySelectorAll('.rail-btn[data-cmd], .dock-pill-btn[data-cmd]').forEach((btn) => {
    btn.addEventListener('click', () => runCommand(btn.dataset.cmd));
  });

  async function runLiveMcpProbe() {
    const dom = domainEl ? domainEl.value : 'work';
    const role = roleEl ? roleEl.value : 'operator';
    if (pulseEl) pulseEl.classList.add('busy');
    append(`\n[MCP-LIVE] Enviando JSON-RPC 2.0 (initialize + tools/list) para POST /mcp [role=${role} dom=${dom}]...\n`);
    try {
      const headers = {
        'Content-Type': 'application/json',
        'X-Onix-Token': TOKEN,
        'X-Onix-Domain': dom,
        'X-Onix-Role': role,
      };
      const r1 = await fetch('/mcp', {
        method: 'POST',
        headers,
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize' }),
      });
      const j1 = await r1.json();
      const r2 = await fetch('/mcp', {
        method: 'POST',
        headers,
        body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }),
      });
      const j2 = await r2.json();
      const info = j1.result?.serverInfo || {};
      const tools = (j2.result?.tools || []).map((t) => t.name);
      append(
        `[OK] MCP ${j1.result?.protocolVersion || '?'} | ${info.name || 'onix'} v${info.version || '?'} | zero_trust=${info.zero_trust} | time_travel=${info.time_travel}\n` +
        `     Ferramentas Zero-Trust (${tools.length}): ${tools.join(', ')}\n`
      );
    } catch (err) {
      append(`[ERRO-MCP] ${err.message}\n`);
    } finally {
      if (pulseEl) pulseEl.classList.remove('busy');
    }
  }
  document.getElementById('btn-test-mcp-live')?.addEventListener('click', runLiveMcpProbe);
  document.getElementById('btn-dock-mcp')?.addEventListener('click', runLiveMcpProbe);

  document.getElementById('btn-refresh').addEventListener('click', refreshReport);
  document.getElementById('btn-clear').addEventListener('click', () => {
    outEl.textContent = '';
  });

  const copyBtn = document.getElementById('btn-copy-out');
  if (copyBtn) {
    copyBtn.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(outEl.textContent || '');
        copyBtn.textContent = 'Copiado!';
        setTimeout(() => { copyBtn.textContent = 'Copiar Saída'; }, 1500);
      } catch {
        append('[AVISO] Permissao de area de transferencia indisponivel neste navegador.\n');
      }
    });
  }

  const pasteBtn = document.getElementById('btn-paste-cmd');
  if (pasteBtn) {
    pasteBtn.addEventListener('click', async () => {
      try {
        const txt = await navigator.clipboard.readText();
        if (txt) {
          inputEl.value += txt;
          inputEl.focus();
        }
      } catch {
        append('[AVISO] Use Ctrl+V para colar no campo de comando.\n');
      }
    });
  }

  // Spotlight Command Palette (Ctrl+K)
  const PALETTE_ITEMS = [
    { label: 'MITRE ATT&CK Heatmap — Correlação em Tempo Real', cmd: 'mitre' },
    { label: 'SigmaHQ Detection Engine — Varredura Comportamental no AuditLog', cmd: 'sigma' },
    { label: 'Agent2Agent (A2A) Signed Agent Card & SPIFFE ID', cmd: 'a2a' },
    { label: 'in-toto Statement v1 + SLSA Provenance (DSSE Ed25519)', cmd: 'slsa' },
    { label: 'Postura Criptográfica Pós-Quântica (NIST FIPS 203 / 204)', cmd: 'pqc' },
    { label: 'Purple Team Chaos Security Drill (MTTD / MTTR)', cmd: 'chaos-drill' },
    { label: 'Âncora Criptográfica Merkle SHA-256 + Ed25519', cmd: 'merkle' },
    { label: 'Time-Travel Matrix Replay (5 Domínios x 4 Papéis)', cmd: 'replay-matrix step-0001' },
    { label: 'Signed Plugin SDK (Ed25519 + Pledge Ceiling)', cmd: 'plugins' },
    { label: 'Motor de Políticas Declarativas (OPA/Rego-lite)', cmd: 'politicas' },
    { label: 'Quarentena Cirúrgica IPS (Status)', cmd: 'quarentena' },
    { label: 'Hub Unificado v6.0 — Mapa dos 10 Subsistemas Integrados', cmd: 'hub' },
    { label: 'Active Defense IDS/IPS — DEFCON, Anti-Ransomware & Auto-Lockdown', cmd: 'escudo ips' },
    { label: 'Pacote Forense IR — Verificar Cadeia de Custódia Ed25519', cmd: 'forense-verificar onix_ir_bundle.zip' },
    { label: 'Plan 9 9P: /onix/ips (Estado IDS/IPS)', cmd: '9p /onix/ips' },
    { label: 'Conformidade Internacional — NIST SP 800-207 / OWASP / ISO 27001 / CIS v8', cmd: 'compliance' },
    { label: 'Plano Executivo CISO — @auditoria-executiva', cmd: '@auditoria-executiva' },
    { label: 'Time-Travel Engine — Linha do Tempo (Diff / Proof / Rollback)', cmd: 'timeline' },
    { label: 'MCP Zero-Trust Kernel — 32 Ferramentas & Snippet Cliente', cmd: 'mcp' },
    { label: 'Sandbox Multi-Camada (MicroVM / WASI / OS Jail)', cmd: 'sandbox' },
    { label: 'Hardware Keystore (Windows DPAPI / TPM 2.0 / TEE)', cmd: 'hwkey test' },
    { label: 'Verificação Formal seL4 (5 Invariantes Zero-Trust)', cmd: 'formal-verify' },
    { label: 'Local AI Bridge (Ollama / llama.cpp / Whisper / DLP)', cmd: 'llm' },
    { label: 'P2P LAN Sync E2EE (Ed25519 + SAS)', cmd: 'p2p-sync' },
    { label: 'Modo Amnésico (Tails RAM-Only / Wipe 3-Passos)', cmd: 'amnesic' },
    { label: 'SystemWatchdog — 6 Invariantes (Audit + SMF + Veriexec + Time-Travel)', cmd: 'watchdog' },
    { label: 'Plan 9 9P: /onix/compliance (Score Frameworks)', cmd: '9p /onix/compliance' },
    { label: 'Plan 9 9P: /onix/timeline (Checkpoints Reversíveis)', cmd: '9p /onix/timeline' },
    { label: 'Ecossistema Universal das 25+ Ferramentas (NATIVE + STDLIB)', cmd: 'ferramentas' },
    { label: 'Portabilidade Universal Multi-SO & Standalone', cmd: 'plataforma' },
    { label: 'Trivy: Auditoria Supply-Chain, SBOM & Containerfile', cmd: 'trivy' },
    { label: 'Nushell: Tabela Estruturada de Ferramentas (nu tools)', cmd: 'nu tools' },
    { label: 'Voz D7: Síntese Acústica Offline (Piper/PCM)', cmd: 'voz Onix OS v6.0 operacional' },
    { label: 'SystemWatchdog — Integridade & Auto-Cura SMF/MINIX', cmd: 'watchdog' },
    { label: 'Onix IA: Consolidação Sináptica REM (Persistir)', cmd: 'consolidar' },
    { label: 'Onix IA: Working Memory (Histórico de Contexto)', cmd: 'contexto' },
    { label: 'Plan 9 9P: /onix/watchdog', cmd: '9p /onix/watchdog' },
    { label: 'Plano Total: @sistema-completo (Hub + Doctor + 16D + Unix + Kali + Office)', cmd: '@sistema-completo' },
    { label: 'System Doctor — Diagnóstico Profissional (11 Pilares)', cmd: 'sistema doctor' },
    { label: 'Onix IA — Status & Memória (16D / 512 Camadas)', cmd: 'cerebro' },
    { label: 'Onix IA: Perguntar ao Córtex 16D (O que é Linux?)', cmd: 'pensar O que e Linux?' },
    { label: 'Onix IA: Memória Semântica D10 (lembrar onix)', cmd: 'lembrar onix' },
    { label: 'Leitura de Memória RAM, Swap & Armazenamento em Disco', cmd: 'memoria' },
    { label: 'Kali Linux SecOps & DFIR Suite (8 Categorias + Ferramentas)', cmd: 'kali' },
    { label: 'Kali: Auditoria de Portas Loopback (127.0.0.1)', cmd: 'kali ports 127.0.0.1' },
    { label: 'Plano Kali: @kali-auditoria (SecOps + L7 + eBPF Watch)', cmd: '@kali-auditoria' },
    { label: 'Imutabilidade A/B & Gerações Verificadas (NixOS)', cmd: 'imutabilidade' },
    { label: 'Identidade Multi-Usuário, PAM & FIDO2/TPM', cmd: 'identidade' },
    { label: 'Telemetria SOC, eBPF & Detecção Fileless', cmd: 'telemetria' },
    { label: 'Runtime Watch (eBPF CO-RE + Canários)', cmd: 'watch' },
    { label: 'Firewall Aplicacional L7 (Estilo Little Snitch)', cmd: 'fwl7' },
    { label: 'Conformidade Corporativa de Frota (Ed25519)', cmd: 'frota' },
    { label: 'Portão de Aprovação FIDO2 / Hardware-Key', cmd: 'fido2-gate' },
    { label: 'Auditoria TCB Memory-Safe (Asterinas / Redox OS)', cmd: 'tcb' },
    { label: 'Atestação Remota Ed25519 (GrapheneOS Auditor)', cmd: 'atestar' },
    { label: 'CapabilityBroker Delegável/Revogável (seL4)', cmd: 'caps' },
    { label: 'Manifesto Declarativo First-Boot Ignition (Flatcar)', cmd: 'ignition' },
    { label: 'Índice de Metadados Haiku BFS (buscar-meta ext=py)', cmd: 'buscar-meta ext=py' },
    { label: 'OpenBSD pledge(2) / unveil(2) & FreeBSD Capsicum', cmd: 'pledge' },
    { label: 'NetBSD Veriexec / Darwin SSV (Integridade SHA-256)', cmd: 'veriexec' },
    { label: 'illumos SMF Service Graph & MINIX 3 Reincarnation Server', cmd: 'smf' },
    { label: 'Plan 9 Namespace Virtual 9P (/onix)', cmd: '9p /onix' },
    { label: 'DTrace Sondas Dinâmicas & Histograma quantize()', cmd: 'dtrace' },
    { label: 'Auditoria de Arquitetura Unix / BSD / POSIX', cmd: 'unix' },
    { label: 'Plano Unix/BSD Completo: @auditoria-unix', cmd: '@auditoria-unix' },
    { label: 'Plan 9 9P: Estado Vivo Pledge (/onix/pledge)', cmd: '9p /onix/pledge' },
    { label: 'DNS Criptografado (DoH / DoT)', cmd: 'rede doh' },
    { label: 'Política VPN Kill-Switch', cmd: 'rede killswitch' },
    { label: 'Postura de Domínio Gaming / GPU (Vulkan/DX12)', cmd: 'gaming' },
    { label: 'Exportar Logs em OpenTelemetry (OTel JSON)', cmd: 'otel 15' },
    { label: 'Permissões Granulares por App (TCC / Flatseal)', cmd: 'pacotes tcc' },
    { label: 'Catálogo Curado Onix Sandbox Store', cmd: 'pacotes catalogo' },
    { label: 'Contêineres, MicroVMs & Sandboxes', cmd: 'conteineres' },
    { label: 'SBOM Criptográfico Assinado (SHA-256 / HMAC)', cmd: 'sbom' },
    { label: 'Auditoria de Isolamento de Kernel & Namespaces', cmd: 'isolamento' },
    { label: 'Subsistemas de Áudio & Bluetooth', cmd: 'hardware audio' },
    { label: 'Subsistemas de VPN & Wi-Fi', cmd: 'rede vpn' },
    { label: 'Tabela Dinâmica (Pivot) Benchmark SOs por Tier', cmd: 'office pivot docs/benchmark_sistemas_operacionais.onixsheet H G' },
    { label: 'Plano: Diagnóstico Enterprise Completo', cmd: '@diagnostico-enterprise' },
    { label: 'Snapshot Declarativo de Estado (NixOS SHA-256)', cmd: 'sistema snapshot' },
    { label: 'Exportar Trilha de Auditoria SIEM CEF', cmd: 'auditoria siem 15' },
    { label: 'Cofre Criptográfico Local (Status HMAC)', cmd: 'cofre status' },
    { label: 'Planilha Benchmark dos Melhores SOs do Mundo', cmd: 'office calc docs/benchmark_sistemas_operacionais.onixsheet' },
    { label: 'Relatório Executivo de Segurança', cmd: 'relatorio' },
    { label: 'Plano: Auditoria Completa Multi-Agente', cmd: '@auditoria-completa' },
    { label: 'Plano: Auditoria de SO (Processos/HW/Rede)', cmd: '@auditoria-so' },
    { label: 'Plano: Contra-Espionagem & Canários', cmd: '@contra-espionagem' },
    { label: 'Status do Onix Office Suite', cmd: 'office status' },
    { label: 'Motores Poliglotas (Rust / C11 / C#)', cmd: 'nativos' },
    { label: 'Auditoria de Processos Ativos', cmd: 'processos' },
    { label: 'Inventário de Hardware & Discos', cmd: 'hardware inventario' },
    { label: 'Firewall & Interfaces de Rede', cmd: 'rede firewall' },
    { label: 'Time-Travel: Branches Efêmeros (Git para o SO)', cmd: 'branch listar' },
    { label: 'Verificar Integridade da Cadeia SHA-256', cmd: 'auditoria' },
  ];

  const palBackdrop = document.getElementById('palette-backdrop');
  const palInput = document.getElementById('palette-input');
  const palList = document.getElementById('palette-list');
  let palMatches = [];
  let palIdx = 0;

  function renderPalette() {
    const q = (palInput.value || '').trim().toLowerCase();
    palMatches = PALETTE_ITEMS.filter(
      (it) => !q || it.label.toLowerCase().includes(q) || it.cmd.toLowerCase().includes(q)
    );
    if (q) {
      palMatches.push({ label: `Executar comando: "${palInput.value.trim()}"`, cmd: palInput.value.trim() });
    }
    palIdx = Math.max(0, Math.min(palIdx, palMatches.length - 1));
    palList.innerHTML = '';
    palMatches.forEach((item, i) => {
      const div = document.createElement('div');
      div.className = `palette-item${i === palIdx ? ' active' : ''}`;
      const span = document.createElement('span');
      span.textContent = item.label;
      const code = document.createElement('code');
      code.textContent = item.cmd.slice(0, 34);
      div.appendChild(span);
      div.appendChild(code);
      div.addEventListener('click', () => {
        closePalette();
        runCommand(item.cmd);
      });
      palList.appendChild(div);
    });
  }

  function openPalette() {
    palBackdrop.classList.remove('hidden');
    palInput.value = '';
    palIdx = 0;
    renderPalette();
    palInput.focus();
  }

  function closePalette() {
    palBackdrop.classList.add('hidden');
  }

  document.getElementById('btn-palette')?.addEventListener('click', openPalette);
  document.getElementById('btn-dock-ai')?.addEventListener('click', openPalette);
  palBackdrop?.addEventListener('click', (e) => {
    if (e.target === palBackdrop) closePalette();
  });
  palInput?.addEventListener('input', () => {
    palIdx = 0;
    renderPalette();
  });
  palInput?.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      closePalette();
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      palIdx = (palIdx + 1) % Math.max(1, palMatches.length);
      renderPalette();
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      palIdx = (palIdx - 1 + Math.max(1, palMatches.length)) % Math.max(1, palMatches.length);
      renderPalette();
    } else if (e.key === 'Enter' && palMatches[palIdx]) {
      e.preventDefault();
      const targetCmd = palMatches[palIdx].cmd;
      closePalette();
      runCommand(targetCmd);
    }
  });

  // Web Onix Office Pro Modal
  const officeBackdrop = document.getElementById('office-backdrop');
  const officeOut = document.getElementById('office-output');
  const officeSvgStage = document.getElementById('office-svg-stage');
  const officeForm = document.getElementById('office-formula-form');
  const officeInput = document.getElementById('office-formula-input');

  function openOfficeModal() {
    if (!officeBackdrop) return;
    officeBackdrop.classList.remove('hidden');
    if (officeInput) officeInput.focus();
  }

  function closeOfficeModal() {
    if (!officeBackdrop) return;
    officeBackdrop.classList.add('hidden');
  }

  async function runOfficeCmd(cmd) {
    if (!officeOut) return;
    const dom = domainEl ? domainEl.value : 'work';
    const role = roleEl ? roleEl.value : 'operator';
    officeOut.textContent = `Executando '${cmd}'...`;
    try {
      const res = await fetch('/api/exec', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Onix-Token': TOKEN },
        body: JSON.stringify({ command: cmd, mode: modeEl.value, domain: dom, role: role, dryRun: false }),
      });
      const data = await res.json();
      officeOut.textContent = data.output || data.error || '(sem saida)';
      refreshReport();
    } catch (err) {
      officeOut.textContent = `[ERRO] ${err.message}`;
    }
  }

  document.getElementById('btn-open-web-office')?.addEventListener('click', openOfficeModal);
  document.getElementById('btn-dock-office')?.addEventListener('click', openOfficeModal);
  document.getElementById('btn-close-office')?.addEventListener('click', closeOfficeModal);
  officeBackdrop?.addEventListener('click', (e) => {
    if (e.target === officeBackdrop) closeOfficeModal();
  });
  document.querySelectorAll('.office-quick').forEach((btn) => {
    btn.addEventListener('click', () => {
      if (officeSvgStage) officeSvgStage.classList.add('hidden');
      runOfficeCmd(btn.dataset.ocmd);
    });
  });
  document.getElementById('btn-office-chart')?.addEventListener('click', async () => {
    if (!officeOut) return;
    officeOut.textContent = 'Gerando gráfico SVG nativo do Benchmark SOs...';
    try {
      const res = await fetch('/api/exec', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Onix-Token': TOKEN },
        body: JSON.stringify({
          command: 'office chart docs/benchmark_sistemas_operacionais.onixsheet A G bar',
          mode: modeEl.value,
          domain: domainEl ? domainEl.value : 'work',
          role: roleEl ? roleEl.value : 'operator',
          dryRun: false,
        }),
      });
      const data = await res.json();
      const rawSvg = String(data.output || '').trim();
      if (officeSvgStage && rawSvg.startsWith('<svg')) {
        const docSvg = new DOMParser().parseFromString(rawSvg, 'image/svg+xml');
        const svgEl = docSvg.documentElement;
        if (svgEl && svgEl.tagName.toLowerCase() === 'svg') {
          svgEl.querySelectorAll('script, foreignObject').forEach((n) => n.remove());
          officeSvgStage.replaceChildren(document.importNode(svgEl, true));
          officeSvgStage.classList.remove('hidden');
          officeOut.textContent = '[OK] Gráfico SVG renderizado com sanitização XML (Zero-Trust).';
          return;
        }
      }
      officeOut.textContent = rawSvg || data.error || '(sem grafico)';
    } catch (err) {
      officeOut.textContent = `[ERRO] ${err.message}`;
    }
  });
  officeForm?.addEventListener('submit', (e) => {
    e.preventDefault();
    const expr = (officeInput?.value || '').trim();
    if (!expr) return;
    const safeExpr = expr.startsWith('=') ? expr : `=${expr}`;
    runOfficeCmd(`office calc ${safeExpr}`);
  });

  // 16D Connectome & 13-Agent Topology Canvas + SOC Wallboard + Live SSE Stream
  const connBackdrop = document.getElementById('connectome-backdrop');
  const connCanvas = document.getElementById('connectome-canvas');

  function renderConnectomeCanvas() {
    if (!connCanvas || !connCanvas.getContext) return;
    const ctx = connCanvas.getContext('2d');
    const w = connCanvas.width;
    const h = connCanvas.height;
    ctx.clearRect(0, 0, w, h);
    ctx.fillStyle = '#070b14';
    ctx.fillRect(0, 0, w, h);
    const cx = w / 2;
    const cy = h / 2;
    const agents = ['system', 'files', 'apps', 'defense', 'linux', 'shield', 'process', 'hardware', 'network', 'office', 'vault', 'packages', 'secops'];
    // Outer ring: 16D Brain dimensions
    for (let i = 0; i < 16; i += 1) {
      const a = (i / 16) * Math.PI * 2 - Math.PI / 2;
      const x = cx + Math.cos(a) * 135;
      const y = cy + Math.sin(a) * 125;
      ctx.strokeStyle = 'rgba(56,189,248,0.18)';
      ctx.beginPath();
      ctx.moveTo(cx, cy);
      ctx.lineTo(x, y);
      ctx.stroke();
      ctx.fillStyle = '#38bdf8';
      ctx.beginPath();
      ctx.arc(x, y, 4, 0, Math.PI * 2);
      ctx.fill();
      ctx.fillStyle = '#94a3b8';
      ctx.font = '10px Consolas, monospace';
      ctx.fillText(`D${i}`, x + (x >= cx ? 7 : -22), y + 3);
    }
    // Inner ring: 13 Closed Zero-Trust Agents
    agents.forEach((ag, i) => {
      const a = (i / agents.length) * Math.PI * 2 - Math.PI / 2;
      const x = cx + Math.cos(a) * 78;
      const y = cy + Math.sin(a) * 74;
      ctx.strokeStyle = 'rgba(52,211,153,0.28)';
      ctx.beginPath();
      ctx.moveTo(cx, cy);
      ctx.lineTo(x, y);
      ctx.stroke();
      ctx.fillStyle = '#34d399';
      ctx.beginPath();
      ctx.arc(x, y, 5, 0, Math.PI * 2);
      ctx.fill();
      ctx.fillStyle = '#e2e8f0';
      ctx.font = '9px Segoe UI, sans-serif';
      ctx.fillText(ag, x - 14, y - 8);
    });
    // Core Hub node
    ctx.fillStyle = '#a78bfa';
    ctx.beginPath();
    ctx.arc(cx, cy, 18, 0, Math.PI * 2);
    ctx.fill();
    ctx.fillStyle = '#070b14';
    ctx.font = 'bold 9px Consolas, monospace';
    ctx.fillText('HUB', cx - 10, cy + 3);
  }

  document.getElementById('btn-open-connectome')?.addEventListener('click', () => {
    if (!connBackdrop) return;
    connBackdrop.classList.remove('hidden');
    renderConnectomeCanvas();
  });
  document.getElementById('btn-close-connectome')?.addEventListener('click', () => {
    connBackdrop?.classList.add('hidden');
  });
  connBackdrop?.addEventListener('click', (e) => {
    if (e.target === connBackdrop) connBackdrop.classList.add('hidden');
  });

  document.getElementById('btn-wallboard')?.addEventListener('click', () => {
    if (!document.fullscreenElement) {
      document.documentElement.requestFullscreen?.().catch(() => {});
    } else {
      document.exitFullscreen?.().catch(() => {});
    }
  });

  // HITL Approvals & Scoped MCP Tokens Governance Modal
  const hitlBackdrop = document.getElementById('hitl-backdrop');
  const hitlApprovalsList = document.getElementById('hitl-approvals-list');
  const mcpTokensList = document.getElementById('mcp-tokens-list');
  const mcpTokenIssued = document.getElementById('mcp-token-issued');
  const mcpTokenForm = document.getElementById('mcp-token-form');

  async function refreshHitlPanel() {
    if (!hitlApprovalsList || !mcpTokensList) return;
    try {
      const [aRes, tRes] = await Promise.all([
        fetch('/api/approvals', { headers: { 'X-Onix-Token': TOKEN } }),
        fetch('/api/mcp-tokens', { headers: { 'X-Onix-Token': TOKEN } }),
      ]);
      const aJson = await aRes.json();
      const tJson = await tRes.json();
      hitlApprovalsList.innerHTML = '';
      const aprs = (aJson.approvals || []).slice(-12).reverse();
      if (!aprs.length) {
        hitlApprovalsList.textContent = 'Nenhuma solicitação HITL pendente.';
      } else {
        aprs.forEach((rec) => {
          const row = document.createElement('div');
          row.className = 'hitl-row';
          const info = document.createElement('span');
          info.textContent = `${rec.id} [${rec.status.toUpperCase()}] ${rec.client}: ${rec.action}`;
          row.appendChild(info);
          if (rec.status === 'pending') {
            const acts = document.createElement('div');
            acts.className = 'hitl-row-actions';
            ['approve', 'deny'].forEach((dec) => {
              const btn = document.createElement('button');
              btn.type = 'button';
              btn.className = 'btn-ghost';
              btn.textContent = dec === 'approve' ? 'Aprovar' : 'Negar';
              btn.addEventListener('click', async () => {
                await fetch('/api/approvals/decide', {
                  method: 'POST',
                  headers: { 'Content-Type': 'application/json', 'X-Onix-Token': TOKEN },
                  body: JSON.stringify({ id: rec.id, decision: dec }),
                });
                refreshHitlPanel();
              });
              acts.appendChild(btn);
            });
            row.appendChild(acts);
          }
          hitlApprovalsList.appendChild(row);
        });
      }

      mcpTokensList.innerHTML = '';
      const toks = tJson.tokens || [];
      if (!toks.length) {
        mcpTokensList.textContent = 'Nenhum token MCP com escopo emitido nesta sessão.';
      } else {
        toks.forEach((tk) => {
          const row = document.createElement('div');
          row.className = 'hitl-row';
          const info = document.createElement('span');
          info.textContent = `${tk.client} (${tk.tokenPrefix}...) [${(tk.allowedTools || []).join(',') || '*'}]`;
          row.appendChild(info);
          mcpTokensList.appendChild(row);
        });
      }
    } catch (err) {
      hitlApprovalsList.textContent = `[ERRO] ${err.message}`;
    }
  }

  function openHitlModal() {
    if (!hitlBackdrop) return;
    hitlBackdrop.classList.remove('hidden');
    refreshHitlPanel();
  }

  function closeHitlModal() {
    hitlBackdrop?.classList.add('hidden');
  }

  document.getElementById('btn-open-hitl')?.addEventListener('click', openHitlModal);
  document.getElementById('btn-dock-hitl')?.addEventListener('click', openHitlModal);
  document.getElementById('btn-close-hitl')?.addEventListener('click', closeHitlModal);
  hitlBackdrop?.addEventListener('click', (e) => {
    if (e.target === hitlBackdrop) closeHitlModal();
  });

  document.getElementById('btn-hitl-demo')?.addEventListener('click', async () => {
    await fetch('/api/approvals/request', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Onix-Token': TOKEN },
      body: JSON.stringify({ client: 'mcp-agent', action: 'files.write', detail: 'demo_hitl.txt' }),
    });
    refreshHitlPanel();
  });

  mcpTokenForm?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const client = (document.getElementById('mcp-client-name')?.value || 'mcp-client').trim();
    const toolsRaw = (document.getElementById('mcp-client-tools')?.value || '').trim();
    const ttlSeconds = Number.parseInt(document.getElementById('mcp-client-ttl')?.value || '3600', 10) || 0;
    const allowedTools = toolsRaw ? toolsRaw.split(',').map((s) => s.trim()).filter(Boolean) : [];
    const res = await fetch('/api/mcp-tokens', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Onix-Token': TOKEN },
      body: JSON.stringify({ client, allowedTools, ttlSeconds }),
    });
    const data = await res.json();
    if (data.ok && mcpTokenIssued) {
      mcpTokenIssued.textContent = `Token emitido (${data.client}): ${data.token}`;
      const revBtn = document.createElement('button');
      revBtn.type = 'button';
      revBtn.className = 'btn-ghost';
      revBtn.textContent = 'Revogar';
      revBtn.addEventListener('click', async () => {
        await fetch('/api/mcp-tokens', {
          method: 'DELETE',
          headers: { 'Content-Type': 'application/json', 'X-Onix-Token': TOKEN },
          body: JSON.stringify({ token: data.token }),
        });
        mcpTokenIssued.textContent = `Token revogado (${data.client}).`;
        refreshHitlPanel();
      });
      mcpTokenIssued.appendChild(document.createTextNode(' '));
      mcpTokenIssued.appendChild(revBtn);
    }
    refreshHitlPanel();
  });

  if (typeof EventSource !== 'undefined' && TOKEN) {
    try {
      const es = new EventSource(`/api/stream?token=${encodeURIComponent(TOKEN)}`);
      es.addEventListener('approval', (ev) => {
        try {
          const rec = JSON.parse(ev.data);
          append(`\n[HITL-MCP] Solicitacao ${rec.id} (${rec.client}: ${rec.action}) -> ${rec.status.toUpperCase()}\n`);
          if (hitlBackdrop && !hitlBackdrop.classList.contains('hidden')) refreshHitlPanel();
        } catch {}
      });
    } catch {}
  }

  // ONIX v7.0 Live Cognitive Stream (SSE) & Merkle Proof-of-Reasoning Studio
  const v7Backdrop = document.getElementById('v7-backdrop');
  const v7TierBadge = document.getElementById('v7-tier-badge');
  const v7ChainBadge = document.getElementById('v7-chain-badge');
  const v7PhaseBar = document.getElementById('v7-phase-bar');
  const v7StreamForm = document.getElementById('v7-stream-form');
  const v7PromptInput = document.getElementById('v7-prompt-input');
  const v7StreamOutput = document.getElementById('v7-stream-output');
  const v7ProofOutput = document.getElementById('v7-proof-output');

  async function refreshV7Ledger() {
    if (!v7ChainBadge) return;
    try {
      const res = await fetch('/api/v1/v7/ledger/verify', { headers: { 'X-Onix-Token': TOKEN } });
      const data = await res.json();
      const lg = data.ledger || {};
      if (data.ok && lg.chain_valid) {
        v7ChainBadge.textContent = `Cadeia Merkle: INTEGRA (${lg.receipts_verified || 0} recibos)`;
      } else {
        v7ChainBadge.textContent = 'Cadeia Merkle: ALERTA DE INTEGRIDADE';
      }
    } catch {
      v7ChainBadge.textContent = 'Cadeia Merkle: indisponivel';
    }
  }

  function openV7Modal() {
    if (!v7Backdrop) return;
    v7Backdrop.classList.remove('hidden');
    refreshV7Ledger();
  }

  function closeV7Modal() {
    v7Backdrop?.classList.add('hidden');
  }

  document.getElementById('btn-open-v7-studio')?.addEventListener('click', openV7Modal);
  document.getElementById('btn-close-v7')?.addEventListener('click', closeV7Modal);
  document.getElementById('btn-v7-verify')?.addEventListener('click', refreshV7Ledger);
  v7Backdrop?.addEventListener('click', (e) => {
    if (e.target === v7Backdrop) closeV7Modal();
  });

  v7StreamForm?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const prompt = (v7PromptInput?.value || '').trim();
    if (!prompt || !v7StreamOutput || !v7ProofOutput) return;
    v7PhaseBar?.querySelectorAll('.v7-step').forEach((el) => el.classList.remove('active'));
    v7StreamOutput.textContent = '';
    v7ProofOutput.textContent = 'Transmitindo eventos SSE ONIX v7.0...';
    try {
      const resp = await fetch('/api/v1/stream/ask', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Onix-Token': TOKEN },
        body: JSON.stringify({ text: prompt }),
      });
      if (!resp.ok || !resp.body) {
        v7StreamOutput.textContent = `[ERRO HTTP ${resp.status}]`;
        return;
      }
      const reader = resp.body.getReader();
      const dec = new TextDecoder('utf-8');
      let buf = '';
      while (true) {
        const chunk = await reader.read();
        if (chunk.done) break;
        buf += dec.decode(chunk.value, { stream: true });
        const frames = buf.split('\n\n');
        buf = frames.pop() || '';
        for (const frame of frames) {
          let evName = 'message';
          let dataStr = '';
          for (const ln of frame.split('\n')) {
            if (ln.startsWith('event:')) evName = ln.slice(6).trim();
            else if (ln.startsWith('data:')) dataStr += ln.slice(5).trim();
          }
          if (!dataStr) continue;
          const payload = JSON.parse(dataStr);
          const stepEl = v7PhaseBar?.querySelector(`.v7-step[data-phase="${evName}"]`);
          if (stepEl) stepEl.classList.add('active');
          if (evName === 'budget_allocated' && v7TierBadge) {
            v7TierBadge.textContent = `Orçamento: ${payload.compute_tier} (${payload.complexity_score})`;
          } else if (evName === 'token_chunk') {
            v7StreamOutput.textContent += payload.text || '';
          } else if (evName === 'proof_sealed') {
            v7ProofOutput.textContent = JSON.stringify(payload, null, 2);
            refreshV7Ledger();
          }
        }
      }
    } catch (err) {
      v7StreamOutput.textContent = `[ERRO] ${err.message}`;
    }
  });

  document.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      if (palBackdrop.classList.contains('hidden')) openPalette();
      else closePalette();
    } else if (e.key === 'Escape') {
      if (!palBackdrop.classList.contains('hidden')) closePalette();
      if (officeBackdrop && !officeBackdrop.classList.contains('hidden')) closeOfficeModal();
      if (connBackdrop && !connBackdrop.classList.contains('hidden')) connBackdrop.classList.add('hidden');
      if (hitlBackdrop && !hitlBackdrop.classList.contains('hidden')) closeHitlModal();
      if (v7Backdrop && !v7Backdrop.classList.contains('hidden')) closeV7Modal();
    }
  });

  append(
    '====================================================================\n' +
    '  ONIX OS v7.0.0 // ONIX v7.0 SSE, SYSTEM 1/2, MERKLE & MCP (35)\n' +
    '  Dica: Ctrl+K Command Palette | Studio SSE v7.0 | Formal Verify.\n' +
    '====================================================================\n'
  );
  refreshReport();
})();
