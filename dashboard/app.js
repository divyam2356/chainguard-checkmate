/* CanaryCage triage console.
 *
 * Reports contain attacker-controlled strings (paths, argv, payload bytes), so
 * every value reaches the DOM through textContent or attributes, never as HTML.
 * The page's CSP also forbids inline scripts and all network requests.
 */
(() => {
  'use strict';

  const RULES = {
    CC001_CANARY_FILE_ACCESS: 'Canary credential file accessed',
    CC002_CANARY_EXFILTRATION: 'Canary secret left the sandbox',
    CC003_UNAUTHORIZED_EGRESS: 'Unauthorized network egress',
    CC004_SUSPICIOUS_EXEC: 'Suspicious command execution',
    CC005_FS_PERSISTENCE: 'Persistence / tampering write',
    CC006_SENSITIVE_SYSTEM_READ: 'Sensitive system file read',
    CC007_SANDBOX_TIMEOUT: 'Detonation limit exceeded',
    CC008_PROC_MEMORY_SCRAPE: 'Process memory / environment scraped',
    CC009_DROP_AND_EXEC: 'Dropped file executed',
  };
  const REGISTRY_HOSTS = ['registry.npmjs.org', 'pypi.org', 'files.pythonhosted.org'];
  const POLICY_DEFAULTS = {
    allowed_hosts: [], ignore_packages: [], fail_on_warning: false, enable_import_phase: true,
    scan_lockfiles: true, install_timeout_sec: 90, import_timeout_sec: 15, max_packages_per_pr: 25,
  };
  const LIMITS = {
    install_timeout_sec: [5, 3600], import_timeout_sec: [2, 600], max_packages_per_pr: [1, 500],
  };
  const HOST_RE = /^(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/;
  const MAX_UPLOAD = 10 * 1024 * 1024;

  const $ = (id) => document.getElementById(id);

  /** Build an element. Strings become text nodes; nothing is parsed as HTML. */
  function h(tag, props, ...children) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(props || {})) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k === 'text') el.textContent = String(v);
      else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v === true ? '' : String(v));
    }
    for (const c of children.flat(Infinity)) {
      if (c === null || c === undefined || c === false) continue;
      el.append(c instanceof Node ? c : document.createTextNode(String(c)));
    }
    return el;
  }
  const clear = (el) => { el.replaceChildren(); return el; };
  const announce = (msg) => { $('live').textContent = ''; setTimeout(() => { $('live').textContent = msg; }, 30); };
  const short = (id) => String(id || '').split('_')[0];

  function badge(kind) {
    const k = String(kind || '').toUpperCase();
    const cls = { CRITICAL: 'critical', FAILED: 'critical', WARNING: 'warning', WARN: 'warning',
                  'PASSED WITH WARNINGS': 'warning', PASSED: 'pass', PASS: 'pass', ERROR: 'error' }[k] || 'neutral';
    const label = k === 'PASSED' ? 'PASS' : (k === 'PASSED WITH WARNINGS' ? 'PASS · WARN' : k || 'N/A');
    return h('span', { class: `badge badge-${cls}`, text: label });
  }

  // ------------------------------------------------------------------ clipboard

  async function copyText(text, btn) {
    const original = btn.dataset.label || btn.textContent;
    btn.dataset.label = original;
    let ok = false;
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        ok = true;
      }
    } catch (_) { ok = false; }
    if (!ok) {
      const ta = h('textarea', { class: 'sr-only', readonly: true, 'aria-hidden': 'true' });
      ta.value = text;
      document.body.append(ta);
      ta.select();
      try { ok = document.execCommand('copy'); } catch (_) { ok = false; }
      ta.remove();
    }
    btn.textContent = ok ? (btn.dataset.copied || 'Copied ✓') : 'Copy failed: select the text';
    btn.classList.toggle('copied', ok);
    announce(ok ? 'Copied to clipboard' : 'Copy failed');
    clearTimeout(btn._t);
    btn._t = setTimeout(() => { btn.textContent = original; btn.classList.remove('copied'); }, 1800);
  }

  function download(name, text, type) {
    const url = URL.createObjectURL(new Blob([text], { type }));
    const a = h('a', { href: url, download: name });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    announce(`Downloaded ${name}`);
  }

  // ------------------------------------------------------------------ theme

  function applyTheme(theme) {
    document.documentElement.dataset.theme = theme;
    const dark = theme === 'dark';
    const btn = $('theme-toggle');
    btn.setAttribute('aria-pressed', String(dark));
    btn.setAttribute('aria-label', dark ? 'Switch to light mode' : 'Switch to dark mode');
  }

  function initTheme() {
    let saved = null;
    try { saved = localStorage.getItem('cc-theme'); } catch (_) { /* storage disabled */ }
    applyTheme(saved === 'light' ? 'light' : 'dark');  // dark is the default on first load
    $('theme-toggle').addEventListener('click', () => {
      const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
      applyTheme(next);
      try { localStorage.setItem('cc-theme', next); } catch (_) { /* ignore */ }
    });
  }

  // ------------------------------------------------------------------ tabs

  function selectTab(name, focus) {
    for (const t of ['triage', 'policy']) {
      const on = t === name;
      const tab = $(`tab-${t}`);
      tab.setAttribute('aria-selected', String(on));
      tab.tabIndex = on ? 0 : -1;
      $(`view-${t}`).hidden = !on;
      if (on && focus) tab.focus();
    }
    if (location.hash !== `#${name}`) history.replaceState(null, '', `#${name}`);
  }

  function initTabs() {
    const tabs = ['triage', 'policy'];
    tabs.forEach((t, i) => {
      const el = $(`tab-${t}`);
      el.addEventListener('click', () => selectTab(t));
      el.addEventListener('keydown', (e) => {
        if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return;
        e.preventDefault();
        selectTab(tabs[(i + (e.key === 'ArrowRight' ? 1 : tabs.length - 1)) % tabs.length], true);
      });
    });
    selectTab(location.hash === '#policy' ? 'policy' : 'triage');
  }

  // ================================================================== TRIAGE

  const state = {
    report: null, sampleId: null, pkg: 'all', q: '', severity: 'ALL', rules: new Set(),
    selected: null, pidFilter: null, selectedPid: null,
  };

  const str = (v, d = '') => (typeof v === 'string' ? v : (v === null || v === undefined ? d : String(v)));
  const num = (v) => (Number.isFinite(Number(v)) ? Number(v) : 0);
  const arr = (v) => (Array.isArray(v) ? v : []);

  /** Validate and normalise a report so malformed input can't break rendering. */
  function normalizeReport(raw) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('The JSON must be an object.');
    const schema = str(raw.schema);
    if (raw.tool !== 'canarycage' && !schema.startsWith('canarycage-report/')) {
      throw new Error('This does not look like a CanaryCage report (expected "tool": "canarycage").');
    }
    if (!Array.isArray(raw.packages)) throw new Error('Report has no "packages" array.');
    let n = 0;
    const packages = raw.packages.map((p, pi) => {
      const c = (p && typeof p.change === 'object' && p.change) || {};
      const change = {
        name: str(c.name, `package ${pi + 1}`), ecosystem: str(c.ecosystem), specifier: str(c.specifier),
        old_specifier: c.old_specifier === null || c.old_specifier === undefined ? null : str(c.old_specifier),
        manifest_path: str(c.manifest_path), line_number: num(c.line_number), transitive: Boolean(c.transitive),
      };
      change.location = str(c.location) || (change.manifest_path ? `${change.manifest_path}:${change.line_number}` : '');
      const findings = arr(p && p.findings).map((f) => {
        f = (f && typeof f === 'object') ? f : {};
        const sev = str(f.severity).toUpperCase() === 'CRITICAL' ? 'CRITICAL' : 'WARNING';
        return {
          uid: `f${n++}`, pkgIndex: pi, rule_id: str(f.rule_id, 'UNKNOWN'), severity: sev,
          phase: str(f.phase), phase_detail: str(f.phase_detail), summary: str(f.summary), detail: str(f.detail),
          syscall_evidence: arr(f.syscall_evidence).map((e) => str(e)), process_lineage: str(f.process_lineage),
          lineage: arr(f.lineage).filter((x) => x && typeof x === 'object').map((x) => ({
            pid: num(x.pid), ppid: x.ppid === null || x.ppid === undefined ? null : num(x.ppid),
            label: str(x.label, str(x.comm, '?')), comm: str(x.comm), argv: arr(x.argv).map((a) => str(a)),
            cwd: str(x.cwd), untrusted: Boolean(x.untrusted),
          })),
          remediation: str(f.remediation), remediation_command: str(f.remediation_command), via: str(f.via),
          pid: f.pid === null || f.pid === undefined ? null : num(f.pid),
          location: str(f.location) || change.location, package: str(f.package, change.name),
        };
      });
      return {
        change, findings, verdict: str(p && p.verdict, findings.length ? 'WARN' : 'PASSED').toUpperCase(),
        phases: arr(p && p.phases).filter((x) => x && typeof x === 'object'),
        notes: arr(p && p.notes).map((x) => str(x)), scanner_errors: arr(p && p.scanner_errors).map((x) => str(x)),
      };
    });
    return {
      result: str(raw.result, 'UNKNOWN').toUpperCase(), base: str(raw.base), version: str(raw.version),
      generated_at: str(raw.generated_at), duration_sec: num(raw.duration_sec),
      environment: (raw.environment && typeof raw.environment === 'object') ? raw.environment : {},
      errors: arr(raw.errors).map((x) => str(x)), packages,
      findings: packages.flatMap((p) => p.findings),
    };
  }

  function fallbackCommand(f, change) {
    const q = (s) => (/^[A-Za-z0-9@%+=:,./_-]+$/.test(s) ? s : `'${s.replace(/'/g, `'"'"'`)}'`);
    if (!change.name || !change.manifest_path) return '';
    const dir = change.manifest_path.includes('/') ? change.manifest_path.slice(0, change.manifest_path.lastIndexOf('/')) : '';
    if (change.ecosystem === 'npm') {
      return change.transitive ? `npm explain${dir ? ` --prefix ${q(dir)}` : ''} ${q(change.name)}`
                               : `npm uninstall${dir ? ` --prefix ${q(dir)}` : ''} ${q(change.name)}`;
    }
    return change.line_number ? `sed -i '${change.line_number}d' ${q(change.manifest_path)}  # removes ${change.name}` : '';
  }

  function loadReport(report, sampleId) {
    state.report = report;
    state.sampleId = sampleId || null;
    state.pkg = 'all';
    state.pidFilter = null;
    state.selectedPid = null;
    state.rules.clear();
    state.q = '';
    $('search').value = '';
    state.severity = 'ALL';
    const first = filteredFindings()[0];
    state.selected = first ? first.uid : null;
    state.selectedPid = first ? first.pid : null;
    renderSamples();
    renderAllTriage();
    announce(`Loaded report: ${report.result}, ${report.findings.length} findings`);
  }

  // ---------------- samples + loader

  function renderSamples() {
    const row = clear($('sample-row'));
    for (const s of window.CANARYCAGE_SAMPLE_REPORTS || []) {
      const r = s.report || {};
      row.append(h('button', {
        class: 'sample', type: 'button', 'aria-pressed': String(state.sampleId === s.id),
        onclick: () => { try { loadReport(normalizeReport(r), s.id); } catch (e) { showLoaderError(e.message); } },
      },
      h('span', { class: 'sample-top' }, h('span', { class: 'sample-title', text: s.title }), badge(r.result)),
      h('span', { class: 'muted small', text: s.description }),
      h('span', { class: 'loc', text: `${arr(r.packages).length} packages · ${num(r.critical)} critical · ${num(r.warnings)} warnings` })));
    }
    if (state.sampleId === 'custom') {
      row.append(h('div', { class: 'sample', 'aria-pressed': 'true' },
        h('span', { class: 'sample-top' }, h('span', { class: 'sample-title', text: 'Your report' }), badge(state.report.result)),
        h('span', { class: 'muted small', text: state.report.base || 'Loaded from file or paste' })));
    }
  }

  function showLoaderError(msg) {
    const el = $('loader-error');
    el.textContent = msg;
    el.hidden = !msg;
  }

  function loadText(text) {
    showLoaderError('');
    let raw;
    try { raw = JSON.parse(text); } catch (e) { showLoaderError(`Invalid JSON: ${e.message}`); return; }
    try {
      loadReport(normalizeReport(raw), 'custom');
      $('loader').hidden = true;
      $('toggle-loader').setAttribute('aria-expanded', 'false');
    } catch (e) { showLoaderError(e.message); }
  }

  function readFile(file) {
    if (!file) return;
    if (file.size > MAX_UPLOAD) { showLoaderError('File is larger than 10 MB.'); return; }
    const fr = new FileReader();
    fr.onload = () => loadText(String(fr.result));
    fr.onerror = () => showLoaderError('Could not read the file.');
    fr.readAsText(file);
  }

  function initLoader() {
    $('toggle-loader').addEventListener('click', () => {
      const open = $('loader').hidden;
      $('loader').hidden = !open;
      $('toggle-loader').setAttribute('aria-expanded', String(open));
      if (open) $('paste-input').focus();
    });
    $('file-input').addEventListener('change', (e) => { readFile(e.target.files[0]); e.target.value = ''; });
    $('paste-load').addEventListener('click', () => loadText($('paste-input').value));
    const dz = $('dropzone');
    dz.addEventListener('dragover', (e) => { e.preventDefault(); dz.classList.add('dragging'); });
    dz.addEventListener('dragleave', () => dz.classList.remove('dragging'));
    dz.addEventListener('drop', (e) => {
      e.preventDefault();
      dz.classList.remove('dragging');
      readFile(e.dataTransfer && e.dataTransfer.files[0]);
    });
  }

  // ---------------- filters

  function filteredFindings() {
    const r = state.report;
    if (!r) return [];
    const q = state.q.trim().toLowerCase();
    return r.findings.filter((f) => {
      if (state.pkg !== 'all' && f.pkgIndex !== state.pkg) return false;
      if (state.severity !== 'ALL' && f.severity !== state.severity) return false;
      if (state.rules.size && !state.rules.has(f.rule_id)) return false;
      if (state.pidFilter !== null && !f.lineage.some((n) => n.pid === state.pidFilter)) return false;
      if (q) {
        const hay = [f.rule_id, f.summary, f.detail, f.package, f.location, f.process_lineage, ...f.syscall_evidence]
          .join('\n').toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  function renderFilters() {
    const r = state.report;
    const sev = clear($('severity-filter'));
    for (const s of ['ALL', 'CRITICAL', 'WARNING']) {
      sev.append(h('button', {
        type: 'button', role: 'radio', 'aria-checked': String(state.severity === s),
        text: s === 'ALL' ? 'All' : s[0] + s.slice(1).toLowerCase(),
        onclick: () => { state.severity = s; renderAllTriage(); },
      }));
    }
    const counts = {};
    for (const f of (r ? r.findings : [])) counts[f.rule_id] = (counts[f.rule_id] || 0) + 1;
    const chips = clear($('rule-filter'));
    for (const id of Object.keys(RULES)) {
      chips.append(h('button', {
        class: 'chip', type: 'button', title: RULES[id], 'aria-pressed': String(state.rules.has(id)),
        onclick: () => { state.rules.has(id) ? state.rules.delete(id) : state.rules.add(id); renderAllTriage(); },
      }, short(id), counts[id] ? h('span', { class: 'chip-count', text: `(${counts[id]})` }) : null));
    }
  }

  function initFilters() {
    $('search').addEventListener('input', (e) => { state.q = e.target.value; syncSelection(); renderFindings(); renderDetail(); });
    $('clear-filters').addEventListener('click', clearFilters);
  }

  // ---------------- summary + packages

  function stat(value, label) {
    return h('div', { class: 'stat' }, h('span', { class: 'stat-value', text: value }), h('span', { class: 'stat-label', text: label }));
  }

  function renderSummary() {
    const r = state.report;
    const el = clear($('summary'));
    if (!r) { el.append(h('p', { class: 'muted', text: 'No report loaded.' })); return; }
    const crit = r.findings.filter((f) => f.severity === 'CRITICAL').length;
    const env = r.environment || {};
    el.append(
      h('div', { class: 'summary-main' }, badge(r.result), h('span', { class: 'summary-result', text: r.result === 'FAILED' ? 'Merge blocked' : (r.result === 'ERROR' ? 'Scanner error' : 'Safe to merge') })),
      stat(String(r.packages.length), 'packages'),
      stat(String(crit), 'critical'),
      stat(String(r.findings.length - crit), 'warnings'),
      stat(`${r.duration_sec.toFixed(1)}s`, 'duration'),
      h('div', { class: 'stat' },
        h('span', { class: 'loc', text: r.base ? `base ${r.base}` : 'base unknown' }),
        h('span', { class: 'loc', text: [env.detonation_user && `user ${env.detonation_user}`, env.network_namespace ? 'import netns on' : null, env.seccomp_bpf ? 'seccomp-bpf' : null].filter(Boolean).join(' · ') })),
    );
    for (const e of r.errors) el.append(h('p', { class: 'form-error', text: `Scanner error: ${e}` }));
  }

  function renderPackages() {
    const list = clear($('pkg-list'));
    const r = state.report;
    if (!r) return;
    const item = (key, name, loc, verdict, count) => h('li', null, h('button', {
      class: 'pkg-btn', type: 'button', 'aria-pressed': String(state.pkg === key),
      onclick: () => { state.pkg = key; state.pidFilter = null; const f = filteredFindings()[0]; state.selected = f ? f.uid : null; renderAllTriage(); },
    }, h('span', { class: 'pkg-line' }, h('span', { class: 'pkg-name', text: name }), verdict ? badge(verdict) : h('span', { class: 'badge badge-neutral', text: String(count) })),
    loc ? h('span', { class: 'loc', text: loc }) : null));
    list.append(item('all', 'All packages', '', null, r.findings.length));
    r.packages.forEach((p, i) => {
      const spec = p.change.specifier ? ` ${p.change.specifier}` : '';
      list.append(item(i, p.change.name, `${p.change.location}${p.change.transitive ? ' · transitive' : ''}${spec ? ' ·' + spec : ''}`, p.verdict));
    });
  }

  // ---------------- findings

  function renderFindings() {
    const list = clear($('finding-list'));
    const r = state.report;
    const items = filteredFindings();
    $('findings-count').textContent = r ? `${items.length} of ${r.findings.length}` : '';
    const pf = clear($('pid-filter'));
    pf.hidden = state.pidFilter === null;
    if (state.pidFilter !== null) {
      pf.append(h('span', { text: `Showing findings whose lineage includes PID ${state.pidFilter}` }),
        h('button', { class: 'btn btn-link', type: 'button', text: 'Show all', onclick: () => { state.pidFilter = null; renderAllTriage(); } }));
    }
    if (!r) return;
    if (!r.findings.length) {
      list.append(h('li', { class: 'empty pass' }, h('strong', { text: 'No findings. ' }),
        `Every dependency was installed and imported under strace without touching canaries, the network, or persistence locations.`));
      return;
    }
    if (!items.length) { list.append(h('li', { class: 'empty', text: 'No findings match these filters.' })); return; }
    for (const f of items) {
      list.append(h('li', null, h('button', {
        class: `finding-btn sev-${f.severity}`, type: 'button', 'aria-current': String(state.selected === f.uid),
        onclick: () => { state.selected = f.uid; state.selectedPid = f.pid; renderFindings(); renderDetail(); if (window.innerWidth < 1180) $('detail').focus(); },
      },
      h('span', { class: 'finding-top' }, badge(f.severity), h('span', { class: 'rule-tag', text: f.rule_id }),
        h('span', { class: 'muted small', text: f.phase_detail || f.phase })),
      h('span', { class: 'finding-title', text: f.summary || RULES[f.rule_id] || f.rule_id }),
      h('span', { class: 'loc', text: `${f.package} · ${f.location}` }),
      h('span', { class: 'finding-detail', text: f.detail }))));
    }
  }

  // ---------------- detail + lineage tree

  function buildTree(findings) {
    const nodes = new Map();
    const roots = [];
    for (const f of findings) {
      let parent = null;
      for (const n of f.lineage) {
        let node = nodes.get(n.pid);
        if (!node) {
          node = { ...n, children: [], findings: new Set() };
          nodes.set(n.pid, node);
          if (parent) parent.children.push(node); else roots.push(node);
        } else if (parent && !parent.children.includes(node) && !roots.includes(node)) {
          parent.children.push(node);
        }
        parent = node;
      }
      if (parent) parent.findings.add(f.uid);
    }
    return { nodes, roots };
  }

  function renderTree(container, findings, current) {
    const { nodes, roots } = buildTree(findings);
    if (!roots.length) {
      container.append(h('p', { class: 'muted small', text: 'No process lineage: this finding came from the post-run SHA-256 integrity check, not a single syscall.' }));
      return;
    }
    const path = new Set(current ? current.lineage.map((n) => n.pid) : []);
    const info = h('div', { class: 'node-info', hidden: true });
    const renderNode = (node) => {
      const btn = h('button', {
        type: 'button',
        class: ['node', node.untrusted ? 'untrusted' : '', node.findings.size ? 'flagged' : '',
                path.has(node.pid) ? 'onpath' : '', state.selectedPid === node.pid ? 'selected' : ''].join(' ').replace(/\s+/g, ' ').trim(),
        'aria-pressed': String(state.selectedPid === node.pid),
        'aria-label': `${node.label}, PID ${node.pid}${node.untrusted ? ', untrusted package code' : ''}${node.findings.size ? `, ${node.findings.size} findings` : ''}`,
        onclick: () => { state.selectedPid = node.pid; renderDetail(); },
      }, h('span', { class: 'node-pid', text: node.pid }), h('span', { class: 'node-label', text: node.label }));
      return h('li', null, btn, node.children.length ? h('ul', null, node.children.map(renderNode)) : null);
    };
    container.append(
      h('div', { class: 'legend' }, h('span', { class: 'lg-untrusted', text: 'package code (tainted)' }), h('span', { class: 'lg-flagged', text: 'raised a finding' })),
      h('ul', { class: 'tree', role: 'tree' }, roots.map(renderNode)), info);
    const sel = state.selectedPid !== null ? nodes.get(state.selectedPid) : null;
    if (sel) {
      info.hidden = false;
      info.append(
        h('div', null, h('strong', { text: `${sel.label} ` }), h('span', { class: 'node-pid', text: `PID ${sel.pid}${sel.ppid !== null ? ` · parent ${sel.ppid}` : ''}` }), ' ',
          sel.untrusted ? h('span', { class: 'badge badge-critical', text: 'untrusted' }) : h('span', { class: 'badge badge-neutral', text: 'package manager' })),
        sel.argv.length ? h('pre', { class: 'code', text: sel.argv.join(' ') }) : null,
        sel.cwd ? h('div', { class: 'loc', text: `cwd ${sel.cwd}` }) : null,
        h('button', { class: 'btn btn-link', type: 'button', text: `Show findings involving PID ${sel.pid}`,
          onclick: () => { state.pidFilter = sel.pid; renderAllTriage(); } }));
    }
  }

  /** Lineage as connected chips: npm (4101) → sh -c (4130) → node postinstall.js (4131). */
  function lineageSteps(f) {
    if (!f.lineage.length) {
      return h('p', { class: 'muted small', text: f.process_lineage || 'No process lineage recorded for this finding.' });
    }
    const steps = [];
    f.lineage.forEach((n, i) => {
      if (i) steps.push(h('li', { class: 'step-arrow', 'aria-hidden': 'true', text: '→' }));
      steps.push(h('li', {
        class: `step${n.untrusted ? ' untrusted' : ''}${n.pid === f.pid ? ' culprit' : ''}`,
        title: n.argv.length ? n.argv.join(' ') : n.label,
      }, h('span', { class: 'step-label', text: n.label }), h('span', { class: 'step-pid', text: `(${n.pid})` })));
    });
    const spoken = f.lineage.map((n) => `${n.label} (${n.pid})`).join(', then ');
    return h('ol', { class: 'lineage-steps', 'aria-label': `Process lineage: ${spoken}` }, steps);
  }

  function kv(pairs) {
    return h('dl', { class: 'kv' }, pairs.filter(([, v]) => v !== '' && v !== null && v !== undefined)
      .map(([k, v]) => [h('dt', { text: k }), h('dd', null, v instanceof Node ? v : String(v))]));
  }

  function renderDetail() {
    const body = clear($('detail-body'));
    const r = state.report;
    const f = r && r.findings.find((x) => x.uid === state.selected);
    if (!f) {
      if (r && !r.findings.length) {
        body.append(h('p', { class: 'muted', text: 'Nothing to triage.' }));
        renderPhases(body, r.packages);
      } else if (r && !filteredFindings().length) {
        body.append(h('div', { class: 'empty empty-detail' },
          h('strong', { class: 'block', text: 'No findings match these filters' }),
          h('span', { class: 'muted small block', text: 'Change the search, severity or rule filters to see syscall evidence and a fix.' }),
          h('button', { class: 'btn btn-ghost', type: 'button', text: 'Clear filters', onclick: clearFilters })));
      } else {
        body.append(h('p', { class: 'muted', text: 'Select a finding to see its syscall evidence, process lineage and fix.' }));
      }
      return;
    }
    const pkg = r.packages[f.pkgIndex];
    const cmd = f.remediation_command || fallbackCommand(f, pkg.change);
    body.append(
      h('div', { class: 'detail-head' }, badge(f.severity), h('span', { class: 'rule-tag', text: f.rule_id })),
      h('h3', { class: 'detail-title', text: f.summary || RULES[f.rule_id] || f.rule_id }),
      h('p', { text: f.detail }),
      kv([['Package', `${f.package}${pkg.change.specifier ? ' ' + pkg.change.specifier : ''}`], ['Location', h('code', { text: f.location })],
          ['Phase', f.phase_detail || f.phase], ['Via', f.via], ['PID', f.pid === null ? '' : String(f.pid)]]),
      h('div', { class: 'subhead', text: 'Process lineage' }),
      lineageSteps(f),
      h('div', { class: 'subhead', text: 'Remediation' }),
      h('div', { class: 'fix' }, h('p', { text: f.remediation }),
        cmd ? h('div', { class: 'cmd-row' }, h('pre', { class: 'code', text: cmd }),
          h('button', { class: 'btn btn-fix', type: 'button', text: 'Copy remediation command', 'data-copied': 'Copied command ✓',
            onclick: (e) => copyText(cmd, e.currentTarget) })) : null),
      h('div', { class: 'subhead', text: `Syscall evidence (${f.syscall_evidence.length})` }),
      h('div', { class: 'evidence' }, f.syscall_evidence.length ? f.syscall_evidence.map((e) => h('pre', { class: 'code', text: e }))
        : h('p', { class: 'muted small', text: 'No syscall recorded.' })),
      h('div', { class: 'subhead', text: 'Process lineage tree' }));
    const tree = h('div');
    body.append(tree);
    renderTree(tree, r.findings.filter((x) => x.pkgIndex === f.pkgIndex), f);
    renderPhases(body, [pkg]);
  }

  function renderPhases(body, packages) {
    body.append(h('div', { class: 'subhead', text: 'Detonation phases' }));
    for (const p of packages) {
      for (const ph of p.phases) {
        const status = ph.skipped ? `skipped (${str(ph.skipped)})` : (ph.timed_out ? 'timed out' : `exit ${str(ph.exit_code, '?')}`);
        body.append(h('div', { class: 'loc', text: `${p.change.name} · ${str(ph.phase)}: ${status}, ${num(ph.duration_sec).toFixed(1)}s, ${num(ph.process_count)} processes traced${arr(ph.notes).length ? ' · ' + arr(ph.notes).map((x) => str(x)).join(' · ') : ''}` }));
      }
      for (const e of p.scanner_errors) body.append(h('p', { class: 'form-error', text: e }));
    }
  }

  /** Keep the Details pane in step with the filtered list: it never shows a finding that is filtered out. */
  function syncSelection() {
    if (!state.report) return;
    const items = filteredFindings();
    if (items.some((f) => f.uid === state.selected)) return;
    const first = items[0] || null;
    state.selected = first ? first.uid : null;
    state.selectedPid = first ? first.pid : null;
  }

  function clearFilters() {
    state.q = ''; $('search').value = ''; state.severity = 'ALL'; state.rules.clear(); state.pidFilter = null;
    state.pkg = 'all';
    renderAllTriage();
  }

  function renderAllTriage() {
    syncSelection();
    renderSummary();
    renderPackages();
    renderFilters();
    renderFindings();
    renderDetail();
  }

  // ================================================================== POLICY

  const policy = JSON.parse(JSON.stringify(POLICY_DEFAULTS));

  function savePolicy() {
    try { localStorage.setItem('cc-policy', JSON.stringify(policy)); } catch (_) { /* ignore */ }
  }

  function loadPolicy() {
    try {
      const saved = JSON.parse(localStorage.getItem('cc-policy') || 'null');
      if (saved && typeof saved === 'object') {
        for (const k of Object.keys(POLICY_DEFAULTS)) {
          if (typeof saved[k] === typeof POLICY_DEFAULTS[k] || (Array.isArray(POLICY_DEFAULTS[k]) && Array.isArray(saved[k]))) policy[k] = saved[k];
        }
        policy.allowed_hosts = policy.allowed_hosts.filter((x) => typeof x === 'string' && HOST_RE.test(x));
        policy.ignore_packages = policy.ignore_packages.filter((x) => typeof x === 'string');
      }
    } catch (_) { /* ignore */ }
  }

  /** Normalise user input to a bare hostname and explain anything we reject. */
  function parseHost(input) {
    let host = input.trim().toLowerCase();
    if (!host) return { error: 'Enter a hostname.' };
    host = host.replace(/^[a-z][a-z0-9+.-]*:\/\//, '').split('/')[0].replace(/\.$/, '');
    if (host.includes('@')) return { error: 'Remove credentials from the host.' };
    host = host.replace(/:\d+$/, '');
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':')) {
      return { error: 'Use a hostname. CanaryCage allowlists names, which it maps to the IPs seen in DNS answers.' };
    }
    // HOST_RE needs two labels after "*.", matching Chainguard's rule (*.com is rejected).
    if (!HOST_RE.test(host)) return { error: `"${host}" is not a valid hostname (wildcards need two labels, e.g. *.example.com).` };
    if (REGISTRY_HOSTS.includes(host)) return { error: `${host} is already allowed by default.` };
    if (policy.allowed_hosts.includes(host)) return { error: `${host} is already in the list.` };
    return { host };
  }

  function renderHosts() {
    const builtin = clear($('builtin-hosts'));
    for (const hst of REGISTRY_HOSTS) {
      builtin.append(h('li', { class: 'host builtin' }, h('span', { text: hst }), h('span', { class: 'small', text: 'built in' })));
    }
    const custom = clear($('custom-hosts'));
    if (!policy.allowed_hosts.length) custom.append(h('li', { class: 'muted small', text: 'No custom hosts yet.' }));
    for (const hst of policy.allowed_hosts) {
      custom.append(h('li', { class: 'host' }, h('span', { text: hst }), h('button', {
        class: 'host-remove', type: 'button', text: 'Remove', 'aria-label': `Remove ${hst}`,
        onclick: () => { policy.allowed_hosts = policy.allowed_hosts.filter((x) => x !== hst); renderPolicy(); announce(`Removed ${hst}`); },
      })));
    }
  }

  function policyJson() {
    const out = {};
    for (const [k, def] of Object.entries(POLICY_DEFAULTS)) {
      const v = policy[k];
      if (Array.isArray(def) ? v.length : v !== def) out[k] = v;
    }
    return JSON.stringify(out, null, 2) + '\n';
  }

  function yamlScalar(s) {
    return /^[a-z0-9.-]+$/.test(s) ? s : JSON.stringify(s);  // "*.x" must be quoted in YAML
  }

  function policyYaml() {
    const hosts = [...REGISTRY_HOSTS, ...policy.allowed_hosts];
    return ['    network:', '      egress:', ...hosts.map((x) => `        - ${yamlScalar(x)}`)].join('\n') + '\n';
  }

  function readLimits() {
    const errors = [];
    for (const [k, [lo, hi]] of Object.entries(LIMITS)) {
      const id = { install_timeout_sec: 'opt-install-timeout', import_timeout_sec: 'opt-import-timeout', max_packages_per_pr: 'opt-max-packages' }[k];
      const el = $(id);
      const v = Number(el.value);
      const ok = Number.isInteger(v) && v >= lo && v <= hi;
      el.setAttribute('aria-invalid', String(!ok));
      if (ok) policy[k] = v; else errors.push(`${k} must be a whole number from ${lo} to ${hi}.`);
    }
    policy.ignore_packages = $('opt-ignore').value.split(/[,\s]+/).map((x) => x.trim()).filter(Boolean);
    const err = $('limits-error');
    err.textContent = errors.join(' ');
    err.hidden = !errors.length;
  }

  function renderPolicy() {
    renderHosts();
    $('opt-fail-on-warning').checked = policy.fail_on_warning;
    $('opt-import-phase').checked = policy.enable_import_phase;
    $('opt-lockfiles').checked = policy.scan_lockfiles;
    $('json-preview').textContent = policyJson();
    $('yaml-preview').textContent = policyYaml();
    savePolicy();
  }

  function syncInputsFromPolicy() {
    $('opt-install-timeout').value = policy.install_timeout_sec;
    $('opt-import-timeout').value = policy.import_timeout_sec;
    $('opt-max-packages').value = policy.max_packages_per_pr;
    $('opt-ignore').value = policy.ignore_packages.join(', ');
  }

  function initPolicy() {
    loadPolicy();
    syncInputsFromPolicy();
    $('policy-form').addEventListener('submit', (e) => {
      e.preventDefault();
      const res = parseHost($('host-input').value);
      const err = $('host-error');
      err.textContent = res.error || '';
      err.hidden = !res.error;
      $('host-input').setAttribute('aria-invalid', String(Boolean(res.error)));
      if (res.host) {
        policy.allowed_hosts.push(res.host);
        $('host-input').value = '';
        renderPolicy();
        announce(`Added ${res.host}`);
      }
    });
    const toggles = { 'opt-fail-on-warning': 'fail_on_warning', 'opt-import-phase': 'enable_import_phase', 'opt-lockfiles': 'scan_lockfiles' };
    for (const [id, key] of Object.entries(toggles)) {
      $(id).addEventListener('change', (e) => { policy[key] = e.target.checked; renderPolicy(); });
    }
    for (const id of ['opt-install-timeout', 'opt-import-timeout', 'opt-max-packages', 'opt-ignore']) {
      $(id).addEventListener('input', () => { readLimits(); renderPolicy(); });
    }
    $('policy-reset').addEventListener('click', () => {
      Object.assign(policy, JSON.parse(JSON.stringify(POLICY_DEFAULTS)));
      syncInputsFromPolicy();
      readLimits();
      renderPolicy();
      announce('Policy reset to defaults');
    });
    document.querySelectorAll('[data-copy]').forEach((btn) => {
      btn.addEventListener('click', () => copyText($(btn.dataset.copy).textContent, btn));
    });
    $('download-json').addEventListener('click', () => download('.canarycage.json', policyJson(), 'application/json'));
    $('download-yaml').addEventListener('click', () => download('ci-egress.yaml', policyYaml(), 'text/yaml'));
    renderPolicy();
  }

  // ================================================================== boot

  function boot() {
    initTheme();
    initTabs();
    initLoader();
    initFilters();
    initPolicy();
    const samples = window.CANARYCAGE_SAMPLE_REPORTS || [];
    if (samples.length) {
      try { loadReport(normalizeReport(samples[0].report), samples[0].id); } catch (e) { showLoaderError(e.message); }
    } else {
      renderSamples();
      renderAllTriage();
    }
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
  else boot();
})();
