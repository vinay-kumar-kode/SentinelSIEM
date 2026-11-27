'use strict';
/* SentinelSIEM dashboard: hash router, live alert feed and page loaders.
   All values from the server are escaped with esc() before they reach innerHTML;
   actions are wired through data-* attributes and one delegated click handler
   (the Content-Security-Policy forbids inline handlers). */

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
const esc = Charts.esc;
const fmtN = Charts.fmt;

// ------------------------------------------------------------------ icons
const ICONS = {
  menu: '<path d="M3 6h18M3 12h18M3 18h18"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  refresh: '<path d="M20 11a8 8 0 1 0-2.3 5.7"/><path d="M20 4v7h-7"/>',
  theme: '<path d="M20.5 14.5A8.5 8.5 0 1 1 9.5 3.5a7 7 0 0 0 11 11z"/>',
  bell: '<path d="M6 9a6 6 0 0 1 12 0c0 6 2.5 8 2.5 8h-17S6 15 6 9z"/><path d="M10 20.5a2 2 0 0 0 4 0"/>',
  settings: '<path d="M4 7h10M18 7h2M4 17h4M12 17h8"/><circle cx="16" cy="7" r="2"/><circle cx="10" cy="17" r="2"/>',
  logout: '<path d="M15 4h3a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-3"/><path d="M10 17l-5-5 5-5M5 12h11"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>',
  close: '<path d="M6 6l12 12M18 6 6 18"/>',
  grid: '<rect x="3.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="3.5" y="13.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="13.5" width="7" height="7" rx="1.5"/>',
  target: '<circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/><path d="M12 1.5v4M12 18.5v4M1.5 12h4M18.5 12h4"/>',
  matrix: '<rect x="3" y="3" width="18" height="18" rx="2"/><path d="M3 9h18M3 15h18M9 3v18M15 3v18"/>',
  alert: '<path d="M12 3.5 2.5 20h19L12 3.5z"/><path d="M12 10v4.5M12 17.5v.01"/>',
  list: '<path d="M8 6h13M8 12h13M8 18h13M3.5 6h.01M3.5 12h.01M3.5 18h.01"/>',
  file: '<path d="M6 2.5h8l5 5v14H6z"/><path d="M14 2.5v5h5"/><path d="m9 14.5 2 2 4-4"/>',
  monitor: '<rect x="2.5" y="4" width="19" height="12.5" rx="2"/><path d="M8 20.5h8M12 16.5v4"/>',
  rules: '<path d="M10 6h11M10 12h11M10 18h11"/><path d="m3 6 1.5 1.5L7 5M3 12l1.5 1.5L7 11M3 18l1.5 1.5L7 17"/>',
  network: '<path d="M2 9a15 15 0 0 1 20 0M5.5 12.5a10 10 0 0 1 13 0M9 16a5 5 0 0 1 6 0"/><path d="M12 19.5v.01"/>',
  terminal: '<rect x="2.5" y="4" width="19" height="16" rx="2"/><path d="m7 9 3 3-3 3M12.5 15h4.5"/>',
};
const ico = (name) => `<span class="ico"><svg viewBox="0 0 24 24" aria-hidden="true">${ICONS[name] || ''}</svg></span>`;

// --------------------------------------------------------------- severity
const SEVS = ['critical', 'high', 'medium', 'low'];
const SEV_LABEL = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };
const SEV_RANGE = { critical: 'Rule level 15 or higher', high: 'Rule level 12 to 14', medium: 'Rule level 7 to 11', low: 'Rule level 0 to 6' };
const SEV_SERIES = ['low', 'medium', 'high', 'critical'].map((k) => ({ key: k, label: SEV_LABEL[k], color: `var(--sev-${k})` }));
const STATUS_LABEL = { new: 'New', investigating: 'Investigating', closed: 'Closed', false_positive: 'False positive' };
const CAT = (n) => n <= 8 ? `var(--cat-${n})` : 'var(--other)';
const sevOf = (l) => l >= 15 ? 'critical' : l >= 12 ? 'high' : l >= 7 ? 'medium' : 'low';
const sevBadge = (s) => `<span class="sev sev-${esc(s)}"><i></i>${esc(SEV_LABEL[s] || s)}</span>`;
const lvl = (n) => `<span class="lvl ${sevOf(+n)}" title="Rule level ${esc(n)}: ${SEV_LABEL[sevOf(+n)]}">${esc(n)}</span>`;
const statusPill = (s) => `<span class="status ${esc(s)}">${esc(STATUS_LABEL[s] || s)}</span>`;

// ---------------------------------------------------------------- format
const pad = (n) => String(n).padStart(2, '0');
function fmtT(ts) {
  if (!ts) return '–';
  const d = new Date(ts * 1000);
  const time = `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  return d.toDateString() === new Date().toDateString() ? time : d.toLocaleDateString(undefined, { month: 'short', day: '2-digit' }) + ' ' + time;
}
const fmtFull = (ts) => ts ? new Date(ts * 1000).toLocaleString(undefined, { year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }) : '–';
function ago(ts) {
  if (!ts) return 'never';
  const s = Math.max(0, Date.now() / 1000 - ts);
  return s < 60 ? Math.round(s) + 's ago' : s < 3600 ? Math.round(s / 60) + 'm ago' : s < 86400 ? Math.round(s / 3600) + 'h ago' : Math.round(s / 86400) + 'd ago';
}
function dur(s) {
  s = Math.floor(s || 0);
  const d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60);
  return d ? `${d}d ${h}h` : h ? `${h}h ${m}m` : `${m}m`;
}
const trunc = (s, n) => { s = String(s ?? ''); return s.length > n ? s.slice(0, n - 1) + '…' : s; };
const bytes = (n) => n >= 1048576 ? (n / 1048576).toFixed(1) + ' MB' : n >= 1024 ? (n / 1024).toFixed(1) + ' KB' : (n || 0) + ' B';

const huntA = (q, html, cls = 'pivot') => `<a class="${cls}" data-hunt="${esc(q)}">${html}</a>`;
const ipLink = (ip) => ip ? `<a class="pivot mono" data-hunt="ip:${esc(ip)}" title="Hunt alerts involving ${esc(ip)}">${esc(ip)}</a>` : '<span class="muted">–</span>';
const agentLink = (h) => h ? huntA('agent:' + h, esc(h)) : '<span class="muted">–</span>';
function techLink(t) {
  const m = /^(T\d{4}(?:\.\d{3})?)\s*(.*)$/.exec(t || '');
  if (!m) return esc(t || '–');
  return `<a class="pivot tech" data-tech="${esc(m[1])}" title="${esc(m[2])}">${esc(m[1])}</a>`;
}
function techFull(t) {
  const m = /^(T\d{4}(?:\.\d{3})?)\s*(.*)$/.exec(t || '');
  return m ? `${techLink(t)} <span class="tech-name">${esc(m[2])}</span>` : esc(t || '–');
}
const kpi = (label, value, sub, sw) => `<div class="kpi"><div class="l">${sw ? `<span class="sw ${sw}"></span>` : ''}${esc(label)}</div><div class="v">${typeof value === 'number' ? fmtN(value) : esc(value)}</div>${sub ? `<div class="s">${esc(sub)}</div>` : ''}</div>`;

// ------------------------------------------------------------------ state
const store = {
  get(k, d) { try { const v = localStorage.getItem('sentinel-' + k); return v === null ? d : v; } catch (e) { return d; } },
  set(k, v) { try { localStorage.setItem('sentinel-' + k, v); } catch (e) { /* ignore */ } },
};
const S = {
  page: 'overview',
  range: store.get('range', '86400'),
  auto: store.get('auto', '1') === '1',
  lastId: null, unread: 0, bell: [], me: null,
  hunt: { q: '', sev: '', offset: 0, maxSeen: null },
  disc: { q: '', offset: 0, rows: [], open: new Set() },
  inc: { status: 'open', sev: '', q: '' },
  rules: { cache: null, q: '', module: '', sev: '' },
  mitre: null,
  ovMaxSeen: null,
  fim: { open: new Set(), events: [] },
  tableMode: new Set(),
  drawer: null,
};
const HUNT_PAGE = 50, DISC_PAGE = 100;

// ------------------------------------------------------------------- api
async function api(path, opt = {}) {
  const r = await fetch(path, Object.assign({ credentials: 'same-origin', cache: 'no-store' }, opt));
  if (r.status === 401) { location.replace('/login'); throw new Error('login required'); }
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
  return d;
}
const post = (path, body) => api(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}) });
const rq = () => 'range=' + encodeURIComponent(S.range);
const rangeLabel = () => { const o = $('#range').selectedOptions[0]; return o ? o.textContent : ''; };

// ------------------------------------------------------------ navigation
const NAV = [
  { title: 'Overview', items: [['overview', 'Overview', 'grid']] },
  { title: 'Threat intelligence', items: [['hunting', 'Threat Hunting', 'target'], ['mitre', 'MITRE ATT&CK', 'matrix']] },
  { title: 'Security operations', items: [['incidents', 'Incidents', 'alert'], ['discover', 'Discover', 'list']] },
  { title: 'Endpoint security', items: [['fim', 'File Integrity', 'file'], ['agents', 'Agents', 'monitor']] },
  { title: 'Management', items: [['rules', 'Rules', 'rules'], ['settings', 'Server status', 'settings']] },
];
const PAGES = {
  overview: { title: 'Overview', load: loadOverview },
  hunting: { title: 'Threat Hunting', group: 'Threat intelligence', load: loadHunting },
  mitre: { title: 'MITRE ATT&CK', group: 'Threat intelligence', load: loadMitre },
  incidents: { title: 'Incidents', group: 'Security operations', load: loadIncidents },
  discover: { title: 'Discover', group: 'Security operations', load: loadDiscover },
  fim: { title: 'File Integrity Monitoring', group: 'Endpoint security', load: loadFim },
  agents: { title: 'Agents', group: 'Endpoint security', load: loadAgents },
  rules: { title: 'Rules', group: 'Management', load: loadRules },
  settings: { title: 'Server status', group: 'Management', load: loadSettings },
};

function renderNav() {
  $('#sidenav').innerHTML = NAV.map((g) => `<div class="nav-group"><div class="nav-title">${esc(g.title)}</div>` +
    g.items.map(([id, label, icon]) => `<a class="nav-link" data-page="${id}" href="#/${id}" title="${esc(label)}">${ico(icon)}<span>${esc(label)}</span>${id === 'incidents' ? '<span class="cnt" id="navIncCount"></span>' : ''}</a>`).join('') +
    '</div>').join('') + '<div class="nav-foot" id="navFoot"></div>';
  $$('[data-icon]').forEach((n) => { n.innerHTML = `<svg viewBox="0 0 24 24" aria-hidden="true">${ICONS[n.dataset.icon] || ''}</svg>`; });
}

function go(page, params) {
  const qs = params ? '?' + new URLSearchParams(params).toString() : '';
  const h = '#/' + page + qs;
  if (location.hash === h) route(); else location.hash = h;
}
function goHunt(q, sev) { S.hunt.q = q || ''; S.hunt.sev = sev || ''; S.hunt.offset = 0; go('hunting', Object.assign({ q: S.hunt.q }, sev ? { severity: sev } : {})); }
function goDiscover(q) { S.disc.q = q || ''; S.disc.offset = 0; go('discover', { q: S.disc.q }); }

function route() {
  const m = /^#\/(\w+)(?:\?(.*))?$/.exec(location.hash || '');
  const page = m && PAGES[m[1]] ? m[1] : 'overview';
  const p = new URLSearchParams((m && m[2]) || '');
  if (page === 'hunting') {
    if (p.has('q')) S.hunt.q = p.get('q');
    S.hunt.sev = p.get('severity') || (p.has('q') ? '' : S.hunt.sev);
    S.hunt.offset = 0;
    $('#hq').value = S.hunt.q;
    $('#hSev').value = S.hunt.sev;
  }
  if (page === 'discover' && p.has('q')) { S.disc.q = p.get('q'); S.disc.offset = 0; S.disc.open.clear(); }
  if (page === 'discover') $('#dq').value = S.disc.q;
  if (page === 'rules' && p.has('q')) { S.rules.q = p.get('q'); $('#rq').value = S.rules.q; }
  S.page = page;
  $$('.page').forEach((s) => s.classList.toggle('active', s.id === 'p-' + page));
  $$('.nav-link').forEach((a) => a.classList.toggle('active', a.dataset.page === page));
  const P = PAGES[page];
  $('#crumbs').innerHTML = (P.group ? `<span>${esc(P.group)}</span><span class="sep">/</span>` : '') + `<span class="cur">${esc(P.title)}</span>`;
  document.title = `${P.title} · SentinelSIEM`;
  document.body.classList.remove('nav-open');
  closeDrawer();
  window.scrollTo(0, 0);
  refresh();
  // Deep links: #/hunting?det=12, #/incidents?inc=3, #/mitre?tech=T1046 open the details panel.
  const open = p.has('det') ? () => openDetection(+p.get('det')) : p.has('inc') ? () => openIncident(+p.get('inc'))
    : p.has('tech') ? () => openTechnique(p.get('tech')) : null;
  if (open) open().catch((e) => toastMsg(e.message));
}

let refreshing = false, again = false;
async function refresh(silent) {
  if (refreshing) { again = true; return; }
  refreshing = true;
  try {
    await PAGES[S.page].load(silent);
  } catch (e) {
    if (e.message !== 'login required') { console.error(e); if (!silent) toastMsg('Could not load data: ' + e.message); }
  } finally {
    refreshing = false;
    if (again) { again = false; refresh(true); }
  }
}

function drawChart(id, fn) {
  fn();
  if (S.tableMode.has(id)) $('#' + id).innerHTML = Charts.tableFor(id);
}

function pager(sel, total, offset, size, onGo) {
  const el = $(sel);
  if (!total) { el.innerHTML = ''; return; }
  el.innerHTML = `<span>${fmtN(offset + 1)}–${fmtN(Math.min(offset + size, total))} of ${fmtN(total)}</span>
    <button class="btn sm" data-off="${Math.max(0, offset - size)}" ${offset ? '' : 'disabled'}>‹ Newer</button>
    <button class="btn sm" data-off="${offset + size}" ${offset + size < total ? '' : 'disabled'}>Older ›</button>`;
  el.querySelectorAll('[data-off]').forEach((b) => b.addEventListener('click', () => { onGo(+b.dataset.off); window.scrollTo(0, 0); }));
}

// ---------------------------------------------------------- alert table
function detTable(list, opt = {}) {
  if (!list.length) {
    return `<div class="empty">${opt.empty || 'No security alerts in this time range yet.<br>Try it: open a terminal on the SIEM host and run <b>nmap 127.0.0.1</b>'}</div>`;
  }
  const isFresh = opt.fresh || (() => false);
  return `<table class="tbl"><thead><tr><th>Time</th><th>Agent</th><th>Source → target</th><th>Technique</th><th>Tactic</th><th>Description</th><th class="num">Level</th><th>Rule ID</th></tr></thead><tbody>` +
    list.map((x) => `<tr class="row${isFresh(x) ? ' fresh' : ''}" data-det="${x.id}">
      <td class="nowrap mono" title="${esc(fmtFull(x.ts))}">${esc(fmtT(x.ts))}</td>
      <td class="nowrap">${agentLink(x.host)}</td>
      <td class="nowrap mono">${ipLink(x.src_ip)}${x.dst_ip ? ' → ' + ipLink(x.dst_ip) + (x.dst_port ? ':' + esc(x.dst_port) : '') : ''}</td>
      <td class="nowrap">${techLink(x.technique)}</td>
      <td class="nowrap">${esc(x.tactic || '–')}</td>
      <td class="wrap"><b>${esc(x.name)}</b>${x.message ? `<div class="muted small" style="margin-top:2px">${esc(trunc(x.message, 170))}</div>` : ''}</td>
      <td class="num">${lvl(x.level)}</td>
      <td class="mono nowrap">${esc(x.rule_id)}</td></tr>`).join('') + '</tbody></table>';
}

// ============================================================== OVERVIEW
async function loadOverview() {
  const d = await api('/api/overview?' + rq());
  $('#ovRangeLbl').textContent = rangeLabel();
  $('#ovSub').textContent = `${fmtN(d.detections)} alerts and ${fmtN(d.events)} events in the ${rangeLabel().toLowerCase()}`;

  // agents summary
  $('#ovAgents').innerHTML = '<div id="ovAgentsDonut"></div>';
  Charts.donut($('#ovAgentsDonut'), [
    { label: 'Active', value: d.agents.active, color: 'var(--good)' },
    { label: 'Disconnected', value: d.agents.disconnected, color: 'var(--bad)' },
  ], { center: d.agents.total === 1 ? 'agent' : 'agents', unit: 'agents', onClick: () => go('agents') });

  // severity tiles (Wazuh bands)
  $('#ovTiles').innerHTML = SEVS.map((s) => `<button class="sev-tile ${s}" data-hunt-sev="${s}" title="Show ${SEV_LABEL[s].toLowerCase()} alerts">
      <span class="t"><span class="sw ${s}"></span>${SEV_LABEL[s]} severity</span><span class="r">${SEV_RANGE[s]}</span>
      <span class="v">${fmtN(d.severity[s])}</span></button>`).join('');

  // module cards
  const bm = Object.fromEntries(d.by_module.map((r) => [r.k, r.n]));
  const logs = d.by_module.filter((r) => !['netsensor', 'procmon', 'fim'].includes(r.k)).reduce((a, r) => a + r.n, 0);
  const mods = [
    ['hunting', '', 'Threat Hunting', 'target', 'Browse every security alert and hunt across agents.', d.detections],
    ['mitre', null, 'MITRE ATT&CK', 'matrix', 'Alerts mapped to adversary tactics and techniques.', null],
    ['hunting', 'source:procmon', 'Process monitor', 'terminal', 'Offensive tools started on a host: nmap, hydra, sqlmap, shells…', bm.procmon || 0],
    ['hunting', 'source:netsensor', 'Network IDS', 'network', 'Port scans, sweeps, spoofing and exploits seen on the wire.', bm.netsensor || 0],
    ['fim', null, 'Integrity monitoring', 'file', 'Changes to accounts, sudoers, SSH keys, cron and services.', bm.fim || 0],
    ['hunting', '-source:procmon -source:netsensor -source:fim', 'Log analysis', 'list', 'SSH, sudo, su, account changes, web and firewall logs.', logs],
    ['incidents', null, 'Incidents', 'alert', 'Grouped alerts to triage, annotate and close.', d.open_incidents, 'open'],
    ['agents', null, 'Agents', 'monitor', 'Machines reporting to this SIEM and their status.', d.agents.active, 'active'],
  ];
  $('#ovModules').innerHTML = mods.map(([page, q, title, icon, desc, n, unit]) => `<button class="module" data-go="${page}"${q !== null ? ` data-q="${esc(q)}"` : ''}>
      <span class="mi">${ico(icon)}</span><span class="mb"><span class="mt">${esc(title)}</span>
      ${n !== null ? `<span class="n">${fmtN(n)} ${unit || (n === 1 ? 'alert' : 'alerts')}</span>` : '<span class="n">&nbsp;</span>'}
      <span class="md">${esc(desc)}</span></span></button>`).join('');

  // latest alerts (live)
  const prev = S.ovMaxSeen;
  $('#ovLatest').innerHTML = detTable(d.latest, { fresh: (x) => prev !== null && x.id > prev });
  if (d.latest.length) S.ovMaxSeen = Math.max(prev || 0, d.latest[0].id);
  else if (S.ovMaxSeen === null) S.ovMaxSeen = 0;

  drawChart('ovEvolution', () => Charts.stacked($('#ovEvolution'), {
    start: d.start, end: d.end, bucket: d.bucket, series: SEV_SERIES, rows: d.level_timeline, unit: 'alerts',
    onClick: () => go('hunting'),
  }));
  Charts.donut($('#ovTech'), d.top_techniques.map((r, i) => ({ label: r.k, value: r.n, color: CAT(i + 1), key: r.k })),
    { center: 'alerts', unit: 'alerts', label: 'Top techniques', empty: 'No ATT&CK-mapped alerts yet', onClick: (r) => openTechnique(r.key.split(' ')[0]) });
  Charts.hbars($('#ovTactics'), d.top_tactics.map((r) => ({ k: r.k, n: r.n })), { unit: 'alerts', onClick: (r) => goHunt(`tactic:"${r.k}"`) });
  Charts.hbars($('#ovAttackers'), d.top_attackers.map((r) => ({ k: r.k, n: r.n, label: `<span class="mono">${esc(r.k)}</span>` })),
    { unit: 'alerts', onClick: (r) => goHunt('ip:' + r.k) });
  Charts.donut($('#ovTopAgents'), d.top_agents.slice(0, 5).map((r, i) => ({ label: r.k, value: r.n, color: CAT(i + 1) })),
    { center: 'alerts', unit: 'alerts', onClick: (r) => goHunt('agent:' + r.label) });

  $('#ovRules').innerHTML = d.top_rules.length ? `<table class="tbl"><thead><tr><th>Rule ID</th><th>Description</th><th class="num">Level</th><th class="num">Count</th></tr></thead><tbody>` +
    d.top_rules.map((r) => `<tr class="row" data-hunt="rule_id:${esc(r.rule_id)}"><td class="mono nowrap">${esc(r.rule_id)}</td><td>${esc(r.name)}</td><td class="num">${lvl(r.level)}</td><td class="num">${fmtN(r.n)}</td></tr>`).join('') +
    '</tbody></table>' : '<div class="empty">No alerts in this time range</div>';

  $('#ovEventsTotal').textContent = fmtN(d.events) + ' events';
  drawChart('ovEvents', () => Charts.stacked($('#ovEvents'), {
    start: d.start, end: d.end, bucket: d.bucket, series: [{ key: 'n', label: 'Events', color: 'var(--cat-1)' }],
    rows: d.event_timeline, unit: 'events', height: 130, onClick: () => goDiscover(''),
  }));
  Charts.hbars($('#ovSources'), d.by_source.map((r) => ({ k: r.k || '(none)', n: r.n })), { unit: 'events', onClick: (r) => goDiscover('source:' + r.k) });
  $('#navIncCount').textContent = d.open_incidents ? fmtN(d.open_incidents) : '';
}

// ======================================================== THREAT HUNTING
const HUNT_CHIPS = ['level:>=12', 'source:procmon', 'source:netsensor', 'process:nmap', 'technique:T1046', 'tactic:"Credential Access"', 'source:fim', 'rule_id:NET-001', '-level:<7'];

async function loadHunting() {
  const qs = new URLSearchParams({ range: S.range, q: S.hunt.q, severity: S.hunt.sev, limit: HUNT_PAGE, offset: S.hunt.offset, summary: '1' });
  $('#hExport').href = '/api/export/detections.csv?' + new URLSearchParams({ range: S.range, q: S.hunt.q, severity: S.hunt.sev });
  $('#hChips').innerHTML = (S.hunt.q || S.hunt.sev ? `<span class="chip on" data-clear-hunt>✕ clear filter</span>` : '') +
    HUNT_CHIPS.map((c) => `<span class="chip${S.hunt.q === c ? ' on' : ''}" data-chip-hunt="${esc(c)}">${esc(c)}</span>`).join('');
  let d;
  try {
    d = await api('/api/detections?' + qs);
  } catch (e) {
    $('#hTable').innerHTML = `<div class="empty">${esc(e.message)}</div>`;
    return;
  }
  const sm = d.summary;
  $('#hKpis').innerHTML = kpi('Total alerts', sm.total, rangeLabel()) +
    kpi('Level 12 or above alerts', sm.level12, 'High and critical', 'high') +
    kpi('Authentication failures', sm.auth_failed, 'Failed logins, sudo and su') +
    kpi('Authentication successes', sm.auth_success, 'Successful logins');
  drawChart('hEvolution', () => Charts.stacked($('#hEvolution'), { start: sm.start, end: sm.end, bucket: sm.bucket, series: SEV_SERIES, rows: sm.timeline, unit: 'alerts' }));
  Charts.hbars($('#hTactics'), sm.tactics.map((r) => ({ k: r.k, n: r.n })), { unit: 'alerts', onClick: (r) => goHunt(`tactic:"${r.k}"`) });
  $('#hCount').textContent = `${fmtN(d.total)} hits`;
  const prev = S.hunt.maxSeen;
  $('#hTable').innerHTML = detTable(d.rows, {
    empty: S.hunt.q || S.hunt.sev ? 'No alerts match this search in the selected time range. Try a wider range (top right).' : undefined,
    fresh: (x) => S.hunt.offset === 0 && prev !== null && x.id > prev,
  });
  if (S.hunt.offset === 0) S.hunt.maxSeen = d.rows.length ? Math.max(prev || 0, ...d.rows.map((r) => r.id)) : (prev ?? 0);
  pager('#hPager', d.total, S.hunt.offset, HUNT_PAGE, (off) => { S.hunt.offset = off; refresh(); });
}

function runHunt() {
  S.hunt.q = $('#hq').value.trim();
  S.hunt.sev = $('#hSev').value;
  S.hunt.offset = 0;
  const params = new URLSearchParams({ q: S.hunt.q });
  if (S.hunt.sev) params.set('severity', S.hunt.sev);
  history.replaceState(null, '', '#/hunting?' + params);
  refresh();
}

// ================================================================ MITRE
async function loadMitre() {
  const d = await api('/api/mitre?' + rq());
  S.mitre = d;
  $('#mTotal').textContent = `${fmtN(d.total)} alerts · ${rangeLabel()}`;
  Charts.hbars($('#mTactics'), d.tactics.filter((t) => t.count).map((t) => ({ k: t.name, n: t.count })),
    { unit: 'alerts', empty: 'No ATT&CK-mapped alerts in this time range', onClick: (r) => goHunt(`tactic:"${r.k}"`) });
  Charts.hbars($('#mTop'), d.top_techniques.map((t) => ({ k: `${t.id} ${t.name}`, n: t.count, id: t.id, label: `<span class="tech">${esc(t.id)}</span> ${esc(t.name)}` })),
    { unit: 'alerts', empty: 'No ATT&CK-mapped alerts in this time range', onClick: (r) => openTechnique(r.id) });
  drawMatrix();
}

function drawMatrix() {
  const d = S.mitre;
  if (!d) return;
  const hide = $('#mHide').checked;
  const max = Math.max(1, ...d.tactics.flatMap((t) => t.techniques.map((x) => x.count)));
  const heat = (n) => n <= 0 ? '' : ' h' + Math.min(5, Math.max(1, Math.ceil(Math.log(n + 1) / Math.log(max + 1) * 5)));
  $('#mMatrix').innerHTML = d.tactics.map((t) => {
    const techs = t.techniques.filter((x) => !hide || x.count);
    return `<div class="mcol"><div class="mhead"><div class="n">${esc(t.name)}</div><div class="m"><span>${esc(t.id)}</span><span>${fmtN(t.count)}</span></div></div>` +
      (techs.map((x) => `<button class="mcell${heat(x.count)}" data-tech="${esc(x.id)}" title="${esc(x.id + ' ' + x.name)}: ${x.count} alerts, ${x.rules.length} rule(s)">
        <div class="tid"><span>${esc(x.id)}</span><b>${x.count ? fmtN(x.count) : ''}</b></div>${esc(x.name)}</button>`).join('') ||
        '<div class="muted small" style="padding:6px 4px">No alerts</div>') + '</div>';
  }).join('');
}

async function openTechnique(tid) {
  if (!tid) return;
  if (!S.mitre) S.mitre = await api('/api/mitre?' + rq());
  const items = S.mitre.tactics.flatMap((t) => t.techniques).filter((x) => x.id === tid);
  const name = items.length ? items[0].name : '';
  const url = items.length ? items[0].url : `https://attack.mitre.org/techniques/${tid.replace('.', '/')}/`;
  const rules = [];
  items.forEach((x) => x.rules.forEach((r) => { if (!rules.some((y) => y.id === r.id)) rules.push(r); }));
  const recent = await api('/api/detections?' + new URLSearchParams({ range: S.range, q: 'technique:' + tid, limit: 15 }));
  openDrawer(`<div class="btn-row"><span class="tag">MITRE ATT&amp;CK technique</span></div>
    <h2><span class="tech">${esc(tid)}</span> ${esc(name)}</h2>
    <div class="muted small">${esc([...new Set(items.map((x) => x.tactic))].join(', '))}</div>
    <div class="kv">
      <div>Alerts in range</div><div>${fmtN(recent.total)} (${esc(rangeLabel().toLowerCase())})</div>
      <div>Reference</div><div><a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(url)}</a></div>
    </div>
    <div class="btn-row"><button class="btn sm primary" data-hunt="technique:${esc(tid)}">Hunt this technique</button></div>
    <h4>Detection rules mapped to ${esc(tid)} (${rules.length})</h4>
    ${rules.length ? `<table class="tbl"><tbody>${rules.map((r) => `<tr class="row" data-rule="${esc(r.id)}"><td class="mono nowrap">${esc(r.id)}</td><td>${esc(r.name)}</td><td class="num">${lvl(r.level)}</td></tr>`).join('')}</tbody></table>` : '<div class="empty">No rule maps to this technique</div>'}
    <h4>Latest alerts</h4>
    ${detTable(recent.rows, { empty: 'No alerts for this technique in the selected time range' })}`);
}

// ============================================================ INCIDENTS
async function loadIncidents() {
  const qs = new URLSearchParams({ range: S.range, status: S.inc.status, severity: S.inc.sev, q: S.inc.q });
  $('#iExport').href = '/api/export/incidents.csv?' + rq();
  const d = await api('/api/incidents?' + qs);
  const c = d.counts || {};
  const all = Object.values(c).reduce((a, b) => a + b, 0);
  const open = (c.new || 0) + (c.investigating || 0);
  const tabs = [['open', 'Open', open], ['new', 'New', c.new || 0], ['investigating', 'Investigating', c.investigating || 0],
    ['closed', 'Closed', c.closed || 0], ['false_positive', 'False positive', c.false_positive || 0], ['', 'All', all]];
  $('#iTabs').innerHTML = tabs.map(([k, l, n]) => `<button class="tab${S.inc.status === k ? ' on' : ''}" role="tab" aria-selected="${S.inc.status === k}" data-inc-tab="${k}">${l}<span class="n">${fmtN(n)}</span></button>`).join('');
  const list = d.incidents;
  $('#iTable').innerHTML = list.length ? `<table class="tbl"><thead><tr><th>Last seen</th><th class="num">Level</th><th>Incident</th><th>Agent</th><th>Source → target</th><th class="num">Hits</th><th>ATT&amp;CK</th><th>Status</th><th>Assignee</th></tr></thead><tbody>` +
    list.map((a) => `<tr class="row" data-inc="${a.id}">
      <td class="nowrap mono" title="first seen ${esc(fmtFull(a.first_seen))}">${esc(fmtT(a.last_seen))}</td>
      <td class="num">${lvl(a.level)}</td>
      <td class="wrap"><b>${esc(a.name)}</b><div class="muted mono small">#${a.id} · ${esc(a.rule_id)}</div></td>
      <td class="nowrap">${agentLink(a.host)}</td>
      <td class="nowrap mono">${ipLink(a.src_ip)}${a.dst_ip ? ' → ' + ipLink(a.dst_ip) : ''}</td>
      <td class="num">${fmtN(a.count)}</td>
      <td class="nowrap">${esc(a.tactic)}<br>${techLink(a.technique)}</td>
      <td>${statusPill(a.status)}</td>
      <td class="nowrap">${a.assignee ? esc(a.assignee) : '<span class="muted">–</span>'}</td></tr>`).join('') + '</tbody></table>'
    : '<div class="empty">No incidents with this filter in the selected time range.</div>';
}

async function openIncident(id) {
  const a = await api('/api/incidents/' + id);
  S.drawer = { type: 'incident', id };
  const r = a.rule || {};
  const relQ = a.src_ip ? 'ip:' + a.src_ip : 'agent:' + (a.host || '');
  openDrawer(`<div class="btn-row">${sevBadge(a.severity)} ${lvl(a.level)} ${statusPill(a.status)}</div>
    <h2>${esc(a.name)}</h2><div class="muted mono small">${esc(a.rule_id)} · incident #${a.id}</div>
    <div class="desc">${esc(a.description)}</div>
    <div class="kv">
      <div>Agent</div><div>${agentLink(a.host)}</div>
      <div>Source (attacker)</div><div class="mono">${ipLink(a.src_ip)}</div>
      <div>Target</div><div class="mono">${ipLink(a.dst_ip)}</div>
      <div>First seen</div><div>${esc(fmtFull(a.first_seen))}</div>
      <div>Last seen</div><div>${esc(fmtFull(a.last_seen))} (${esc(ago(a.last_seen))})</div>
      <div>Occurrences</div><div>${fmtN(a.count)}</div>
      <div>MITRE ATT&amp;CK</div><div>${esc(a.tactic)} · ${techFull(a.technique)}</div>
      <div>Detection logic</div><div class="mono small">${esc(r.logic || '')}</div>
      <div>How it is triggered</div><div class="muted">${esc(r.lab || '')}</div>
      <div>Assignee</div><div>${a.assignee ? esc(a.assignee) : '<span class="muted">Unassigned</span>'} <button class="btn sm" data-inc-assign="${a.id}">Assign to me</button></div>
      ${a.updated_by ? `<div>Last updated by</div><div>${esc(a.updated_by)}</div>` : ''}
    </div>
    <h4>Triage</h4>
    <div class="btn-row">
      <button class="btn sm" data-inc-status="investigating" data-id="${a.id}">Investigating</button>
      <button class="btn sm" data-inc-status="closed" data-id="${a.id}">Close (true positive)</button>
      <button class="btn sm" data-inc-status="false_positive" data-id="${a.id}">False positive</button>
      <button class="btn sm" data-inc-status="new" data-id="${a.id}">Reopen</button>
    </div>
    <label class="sr-only" for="incNotes">Analyst notes</label>
    <textarea class="input" id="incNotes" placeholder="Analyst notes: what happened, impact, evidence, recommended action…">${esc(a.notes)}</textarea>
    <div class="btn-row"><button class="btn primary sm" data-inc-save="${a.id}">Save notes</button><span class="muted small" id="incSaved"></span></div>
    <h4>Alerts in this incident (${a.detections.length})</h4>
    ${a.detections.map((x) => `<div class="evline row" data-det="${x.id}" style="cursor:pointer"><b>${esc(fmtT(x.ts))} · level ${esc(x.level)}</b><br>${esc(trunc(x.message, 300))}</div>`).join('') || '<div class="empty">none</div>'}
    <h4>Evidence (latest ${a.evidence.length})</h4>
    ${a.evidence.slice().reverse().map((e) => `<div class="evline"><b>${esc(fmtT(e.ts))} ${esc(e.source)} ${esc(e.src || '')}→${esc(e.dst || '')}${e.port ? ':' + esc(e.port) : ''}</b><br>${esc(e.msg)}</div>`).join('')}
    <h4>Related events ±10 min (${a.related.length}) <a class="link" data-discover="${esc(relQ)}">open in Discover</a></h4>
    ${a.related.map((e) => `<div class="evline"><b>${esc(fmtT(e.ts))} [${esc(e.source)}/${esc(e.action)}]</b> ${esc(trunc(e.raw || e.message, 400))}</div>`).join('') || '<div class="empty">none</div>'}`);
}

async function setIncident(id, body, reopen = true) {
  try {
    await post('/api/incidents/' + id, body);
    if (reopen) await openIncident(id);
    if (S.page === 'incidents' || S.page === 'overview') refresh(true);
    return true;
  } catch (e) {
    toastMsg('Could not update the incident: ' + e.message);
    return false;
  }
}

// ============================================================= DISCOVER
const DISC_CHIPS = ['action:login_failed', 'source:sshd', 'process:nmap', 'source:procmon', 'source:netsensor', 'action:port_scan', 'source:fim', 'action:privilege_escalation', 'category:web', 'source:sudo', '-source:netsensor'];

async function loadDiscover() {
  $('#dChips').innerHTML = (S.disc.q ? '<span class="chip on" data-clear-disc>✕ clear</span>' : '') +
    DISC_CHIPS.map((c) => `<span class="chip${S.disc.q === c ? ' on' : ''}" data-chip-disc="${esc(c)}">${esc(c)}</span>`).join('');
  $('#dExport').href = '/api/export/events.csv?' + new URLSearchParams({ range: S.range, q: S.disc.q });
  let d;
  try {
    d = await api('/api/events?' + new URLSearchParams({ range: S.range, q: S.disc.q, limit: DISC_PAGE, offset: S.disc.offset, hist: '1' }));
  } catch (e) {
    $('#dTable').innerHTML = `<div class="empty">${esc(e.message)}</div>`;
    $('#dPager').innerHTML = '';
    return;
  }
  S.disc.rows = d.events;
  $('#dCount').textContent = `${fmtN(d.total)} hits`;
  Charts.stacked($('#dHist'), { start: d.hist.start, end: d.hist.end, bucket: d.hist.bucket, series: [{ key: 'n', label: 'Events', color: 'var(--cat-1)' }], rows: d.hist.rows, unit: 'events', height: 120 });
  drawDiscover();
  pager('#dPager', d.total, S.disc.offset, DISC_PAGE, (off) => { S.disc.offset = off; refresh(); });
}

function eventSummary(e) {
  if (e.category === 'web' && e.url) {
    return `<b>${esc(e.method || '')} ${esc(trunc(e.url, 200))}</b>${e.status ? ' → ' + esc(e.status) : ''}${e.user_agent ? `<br><span class="muted">UA: ${esc(trunc(e.user_agent, 120))}</span>` : ''}`;
  }
  return esc(trunc(e.raw || e.message, 320));
}

function drawDiscover() {
  const rows = S.disc.rows;
  if (!rows.length) { $('#dTable').innerHTML = '<div class="empty">No events match. Try a wider time range or another query.</div>'; return; }
  $('#dTable').innerHTML = `<table class="tbl"><thead><tr><th>Time</th><th>Agent</th><th>Source</th><th>Action</th><th>Source IP → destination</th><th>User</th><th>Message</th></tr></thead><tbody>` +
    rows.map((e, i) => {
      const open = S.disc.open.has(e.id);
      const doc = {};
      Object.keys(e).forEach((k) => { if (e[k] !== null && e[k] !== '') doc[k] = e[k]; });
      doc.time = fmtFull(e.ts);
      return `<tr class="row" data-ev="${i}">
        <td class="nowrap mono" title="${esc(fmtFull(e.ts))}">${esc(fmtT(e.ts))}</td>
        <td class="nowrap">${e.host ? `<a class="pivot" data-discover="agent:${esc(e.host)}">${esc(e.host)}</a>` : '–'}</td>
        <td class="nowrap"><a class="pivot" data-discover="source:${esc(e.source)}">${esc(e.source)}</a></td>
        <td class="nowrap"><span class="tag">${esc(e.action)}</span></td>
        <td class="nowrap mono">${e.src_ip ? `<a class="pivot" data-discover="ip:${esc(e.src_ip)}">${esc(e.src_ip)}</a>` : '–'}${e.dst_ip ? ' → ' + esc(e.dst_ip) + (e.dst_port ? ':' + esc(e.dst_port) : '') : ''}</td>
        <td class="mono nowrap">${esc(e.user || '')}</td>
        <td class="msg mono">${eventSummary(e)}</td></tr>` +
        (open ? `<tr class="detail"><td colspan="7"><pre>${esc(JSON.stringify(doc, null, 2))}</pre></td></tr>` : '');
    }).join('') + '</tbody></table>';
}

// ================================================================== FIM
async function loadFim() {
  const d = await api('/api/fim?' + rq());
  const c = d.counts || {};
  const changes = (c.fim_modified || 0) + (c.fim_added || 0) + (c.fim_deleted || 0);
  $('#fKpis').innerHTML = kpi('Monitored files', d.files.length, d.enabled ? `checked every ${d.interval}s` : 'FIM is off') +
    kpi('Changes', changes, rangeLabel()) + kpi('Modified', c.fim_modified || 0) + kpi('Added', c.fim_added || 0) +
    kpi('Deleted', c.fim_deleted || 0) + kpi('FIM alerts', d.alerts || 0, 'rule hits');
  $('#fScan').textContent = d.last_scan ? `last scan ${ago(d.last_scan)}` : '';
  S.fim.events = d.events;
  const label = { fim_modified: 'modified', fim_added: 'added', fim_deleted: 'deleted' };
  $('#fEvents').innerHTML = d.events.length ? `<table class="tbl"><thead><tr><th>Time</th><th>Agent</th><th>Change</th><th>File</th><th>Category</th><th>Owner</th><th>Details</th></tr></thead><tbody>` +
    d.events.map((e, i) => `<tr class="row" data-fim="${i}">
      <td class="nowrap mono">${esc(fmtT(e.ts))}</td><td class="nowrap">${esc(e.host)}</td>
      <td><span class="tag">${esc(label[e.action] || e.action)}</span></td>
      <td class="mono wrap">${esc(e.path)}</td><td class="nowrap">${esc(e.service)}</td><td class="mono">${esc(e.user || '')}</td>
      <td class="msg">${esc(trunc(e.message, 200))}<div class="muted small">click to show what changed</div></td></tr>` +
      (S.fim.open.has(e.id) ? `<tr class="detail"><td colspan="7">${diffHtml(e.raw)}</td></tr>` : '')).join('') + '</tbody></table>'
    : `<div class="empty">${d.enabled ? 'No file changes in this time range. Try: <b>sudo useradd testuser</b> or <b>echo "# test" | sudo tee -a /etc/hosts</b>' : 'File integrity monitoring is disabled on this server.'}</div>`;
  $('#fFiles').innerHTML = d.files.length ? `<table class="tbl"><thead><tr><th>Path</th><th>Category</th><th class="num">Size</th><th>Permissions</th><th>Owner</th><th>Modified</th><th>SHA-256</th></tr></thead><tbody>` +
    d.files.map((f) => `<tr><td class="mono wrap">${esc(f.path)}</td><td>${esc(f.category)}</td><td class="num">${esc(bytes(f.size))}</td>
      <td class="mono">${esc(f.mode)}</td><td class="mono">${esc(f.owner)}:${esc(f.group)}</td><td class="nowrap">${esc(fmtT(f.mtime))}</td>
      <td class="mono" title="${esc(f.sha256 || 'not readable (run as root)')}">${f.sha256 ? esc(f.sha256.slice(0, 16)) + '…' : '<span class="muted">unreadable</span>'}</td></tr>`).join('') + '</tbody></table>'
    : '<div class="empty">No monitored files.</div>';
}

function diffHtml(raw) {
  const text = String(raw || '');
  if (!text.startsWith('---')) return `<pre>${esc(text)}</pre>`;
  return '<pre class="diff">' + text.split('\n').map((l) => {
    const cls = l.startsWith('+') && !l.startsWith('+++') ? 'add' : l.startsWith('-') && !l.startsWith('---') ? 'del' : '';
    return cls ? `<span class="${cls}">${esc(l)}</span>` : esc(l);
  }).join('\n') + '</pre>';
}

// =============================================================== AGENTS
async function loadAgents() {
  const d = await api('/api/agents?' + rq());
  const act = d.agents.filter((a) => a.status === 'active').length;
  $('#aKpis').innerHTML = kpi('Active', act, 'sent data in the last 10 minutes') +
    kpi('Disconnected', d.agents.length - act, 'silent for more than 10 minutes') +
    kpi('Total agents', d.agents.length) +
    kpi('Alerts', d.agents.reduce((s, a) => s + a.alerts, 0), rangeLabel());
  $('#aTable').innerHTML = `<table class="tbl"><thead><tr><th>ID</th><th>Name</th><th>IP address</th><th>Operating system</th><th>Collectors</th><th class="num">Events</th><th class="num">Alerts</th><th>Last keep alive</th><th>Status</th></tr></thead><tbody>` +
    d.agents.map((a) => `<tr><td class="mono">${esc(a.id)}</td>
      <td class="nowrap"><b>${esc(a.name)}</b>${a.manager ? ' <span class="tag">server</span>' : ''}</td>
      <td class="mono">${esc(a.ip || '–')}</td><td>${esc(a.os || '–')}</td>
      <td>${a.sources.map((s) => `<span class="tag">${esc(s)}</span>`).join('') || '<span class="muted">–</span>'}</td>
      <td class="num">${fmtN(a.events)}</td>
      <td class="num">${a.alerts ? huntA('agent:' + a.name, fmtN(a.alerts)) : '0'}${a.max_level ? ' ' + lvl(a.max_level) : ''}</td>
      <td class="nowrap" title="${esc(fmtFull(a.last_seen))}">${esc(ago(a.last_seen))}</td>
      <td><span class="state ${esc(a.status)}">${a.status === 'active' ? 'Active' : 'Disconnected'}</span></td></tr>`).join('') + '</tbody></table>';
  $$('.sipv').forEach((e) => { e.textContent = location.hostname; });
  $$('.wport').forEach((e) => { e.textContent = location.port || (location.protocol === 'https:' ? '443' : '80'); });
}

// ================================================================ RULES
async function loadRules(silent) {
  if (!S.rules.cache || !silent) S.rules.cache = (await api('/api/rules')).rules;
  const sel = $('#rModule');
  if (sel.options.length <= 1) {
    [...new Set(S.rules.cache.map((r) => r.module))].sort().forEach((m) => sel.add(new Option(m, m)));
    sel.value = S.rules.module;
  }
  drawRules();
}

function drawRules() {
  const q = S.rules.q.toLowerCase();
  const list = (S.rules.cache || []).filter((r) => (!q || JSON.stringify(r).toLowerCase().includes(q)) &&
    (!S.rules.module || r.module === S.rules.module) && (!S.rules.sev || r.severity === S.rules.sev));
  $('#rTable').innerHTML = list.length ? `<table class="tbl"><thead><tr><th>ID</th><th class="num">Level</th><th>Rule</th><th>Module</th><th>ATT&amp;CK</th><th>Logic</th><th>How to trigger it in a lab</th><th class="num">Hits</th></tr></thead><tbody>` +
    list.map((r) => `<tr><td class="mono nowrap">${esc(r.id)}</td><td class="num">${lvl(r.level)}</td>
      <td style="min-width:240px"><b>${esc(r.name)}</b><div class="muted small">${esc(r.description)}</div></td>
      <td class="nowrap">${esc(r.module)}</td>
      <td class="nowrap">${esc(r.tactic)}<br>${techFull(r.technique)}</td>
      <td class="mono" style="font-size:11px;color:var(--text-2);max-width:280px;overflow-wrap:anywhere">${esc(r.logic)}</td>
      <td class="mono" style="font-size:11.5px;color:var(--text-3);max-width:260px">${esc(r.lab)}</td>
      <td class="num">${r.hits ? huntA('rule_id:' + r.id, fmtN(r.hits)) : '0'}</td></tr>`).join('') + '</tbody></table>'
    : '<div class="empty">No rule matches this filter.</div>';
}

// ============================================================= SETTINGS
async function loadSettings() {
  const d = await api('/api/status');
  $('#sSub').textContent = `${d.name} ${d.version} on ${d.hostname} (${d.ip}) · ${d.os} · up ${dur(d.uptime)}`;
  $('#sModules').innerHTML = d.modules.map((m) => `<div class="mod-card"><div class="h"><span>${esc(m.name)}</span><span class="state ${m.enabled ? 'on' : 'off'}">${m.enabled ? 'On' : 'Off'}</span></div><div class="d">${esc(m.detail)}</div></div>`).join('');
  const st = d.stats || {};
  $('#sKpis').innerHTML = kpi('Events received', st.received || 0, 'since start') + kpi('Events per second', st.eps || 0, 'last 5 s') +
    kpi('Alerts', st.detections || 0, 'since start') + kpi('Incidents opened', st.incidents || 0, 'since start') + kpi('Dropped', st.dropped || 0, 'queue full');
  $('#sDb').innerHTML = `<div>File</div><div class="mono">${esc(d.db.path)}</div><div>Size</div><div>${esc(bytes(d.db.size))}</div>
    <div>Events</div><div>${fmtN(d.db.events)}</div><div>Alerts</div><div>${fmtN(d.db.detections)}</div>
    <div>Incidents</div><div>${fmtN(d.db.incidents)}</div><div>Detection rules</div><div>${fmtN(d.rules)}</div>
    <div>Login</div><div>${d.auth ? 'required' : 'disabled (--no-auth)'}</div>`;
}

// ========================================================= detection drawer
function alertDoc(d) {
  const ev = d.event || {};
  const data = {};
  Object.keys(ev).forEach((k) => { if (!['ts', 'raw', 'message', 'host', 'source'].includes(k)) data[k] = ev[k]; });
  return {
    timestamp: new Date(d.ts * 1000).toISOString(),
    id: d.id,
    rule: { id: d.rule_id, level: d.level, description: d.name, severity: d.severity,
      mitre: { id: [d.technique_id], tactic: [d.tactic], technique: [d.technique_name] } },
    agent: { name: d.host },
    location: d.source,
    data,
    full_log: ev.raw || ev.message || d.message,
  };
}

async function openDetection(id) {
  const d = await api('/api/detections/' + id);
  S.drawer = { type: 'detection', id };
  const r = d.rule || {};
  const ev = d.event || {};
  const fimDiff = d.source === 'fim' && ev.raw && String(ev.raw).startsWith('---');
  openDrawer(`<div class="btn-row">${sevBadge(d.severity)} ${lvl(d.level)} <span class="tag">${esc(d.source)}</span></div>
    <h2>${esc(d.name)}</h2><div class="muted mono small">${esc(d.rule_id)} · alert #${d.id}</div>
    ${r.description ? `<div class="desc">${esc(r.description)}</div>` : ''}
    <div class="kv">
      <div>Time</div><div>${esc(fmtFull(d.ts))} (${esc(ago(d.ts))})</div>
      <div>Agent</div><div>${agentLink(d.host)}</div>
      <div>Source</div><div class="mono">${ipLink(d.src_ip)}</div>
      <div>Target</div><div class="mono">${ipLink(d.dst_ip)}${d.dst_port ? ':' + esc(d.dst_port) : ''}</div>
      ${d.user ? `<div>User</div><div class="mono">${esc(d.user)}</div>` : ''}
      ${d.process ? `<div>Process</div><div class="mono">${huntA('process:' + d.process, esc(d.process))}</div>` : ''}
      ${ev.path ? `<div>File</div><div class="mono">${esc(ev.path)}</div>` : ''}
      <div>MITRE tactic</div><div>${d.tactic ? huntA(`tactic:"${d.tactic}"`, esc(d.tactic)) : '–'}</div>
      <div>MITRE technique</div><div>${d.technique_id ? `${techLink(d.technique)} ${esc(d.technique_name)} · <a href="${esc(d.mitre_url)}" target="_blank" rel="noopener noreferrer">attack.mitre.org</a>` : '–'}</div>
      <div>Rule level</div><div>${lvl(d.level)} ${esc(SEV_LABEL[d.severity] || '')} · ${esc(SEV_RANGE[d.severity] || '')}</div>
      <div>Detection logic</div><div class="mono small">${esc(r.logic || '')}</div>
      <div>How it is triggered</div><div class="muted">${esc(r.lab || '')}</div>
      ${d.incident ? `<div>Incident</div><div><a class="pivot" data-inc="${d.incident.id}">#${d.incident.id}</a> ${statusPill(d.incident.status)} · ${fmtN(d.incident.count)} hits${d.incident.assignee ? ' · ' + esc(d.incident.assignee) : ''}</div>` : ''}
    </div>
    <div class="btn-row">
      ${d.incident ? `<button class="btn sm primary" data-inc="${d.incident.id}">Open incident &amp; triage</button>` : ''}
      ${d.src_ip ? `<button class="btn sm" data-hunt="ip:${esc(d.src_ip)}">Hunt ${esc(d.src_ip)}</button>` : ''}
      <button class="btn sm" data-hunt="rule_id:${esc(d.rule_id)}">All ${esc(d.rule_id)} alerts</button>
      ${d.host ? `<button class="btn sm" data-discover="agent:${esc(d.host)}">Raw events from ${esc(d.host)}</button>` : ''}
    </div>
    <h4>${fimDiff ? 'What changed' : 'Full log'}</h4>
    ${fimDiff ? diffHtml(ev.raw) : `<pre>${esc(ev.raw || ev.message || d.message || '')}</pre>`}
    <h4>Alert document (JSON)</h4>
    <pre>${esc(JSON.stringify(alertDoc(d), null, 2))}</pre>`);
}

// ================================================================ drawer
function openDrawer(html) {
  $('#drawerBody').innerHTML = html;
  $('#drawer').classList.add('open');
  $('#drawer').setAttribute('aria-hidden', 'false');
  $('#drawerScrim').classList.add('open');
  $('#drawer').scrollTop = 0;
}
function closeDrawer() {
  $('#drawer').classList.remove('open');
  $('#drawer').setAttribute('aria-hidden', 'true');
  $('#drawerScrim').classList.remove('open');
  S.drawer = null;
}
const drawerOpen = () => $('#drawer').classList.contains('open');

// ========================================================= live + toasts
function setLive(ok, d) {
  const dot = $('#liveDot');
  dot.classList.toggle('on', ok);
  dot.classList.toggle('off', !ok);
  if (!ok) { $('#liveTxt').textContent = 'SIEM offline'; return; }
  const st = d.stats || {};
  $('#liveTxt').textContent = `Live · ${fmtN(st.received || 0)} events · ${st.eps || 0}/s`;
  $('#live').title = 'Last event ' + ago(d.last_event);
}

async function poll() {
  try {
    const d = await api('/api/live?after=' + (S.lastId === null ? -1 : S.lastId));
    setLive(true, d);
    if (S.lastId === null || d.latest_id < S.lastId) { S.lastId = d.latest_id; return; }
    if (d.new.length) {
      S.lastId = d.new[d.new.length - 1].id;
      onNewAlerts(d.new);
    }
  } catch (e) {
    setLive(false);
  }
}

function onNewAlerts(list) {
  S.bell = list.slice().reverse().concat(S.bell).slice(0, 40);
  const important = list.filter((x) => x.level >= 7);
  S.unread += important.length;
  updateBell();
  if (important.length) alertToasts(important);
  if (S.auto && !drawerOpen() && !typing() && ['overview', 'hunting', 'incidents', 'mitre', 'fim', 'agents'].includes(S.page)) refresh(true);
}

function updateBell() {
  const b = $('#bellCount');
  b.textContent = S.unread > 99 ? '99+' : String(S.unread);
  b.classList.toggle('hidden', !S.unread);
  $('#bellMenu').innerHTML = `<div class="dd-head" style="display:flex;justify-content:space-between;align-items:center"><b>Latest alerts</b><a class="link" data-go="hunting">View all</a></div>` +
    (S.bell.length ? S.bell.map((x) => `<div class="bell-item" data-det="${x.id}"><span class="stripe" style="background:var(--sev-${esc(x.severity)})"></span>
      <div><div class="t">${esc(x.name)}</div><div class="s">${esc(SEV_LABEL[x.severity])} · level ${esc(x.level)} · ${esc(x.host || '')} · ${esc(ago(x.ts))}</div></div></div>`).join('')
      : '<div class="empty">No new alerts since you opened the dashboard.</div>');
}

function alertToasts(list) {
  const host = $('#toasts');
  list.slice(-3).forEach((x) => {
    const n = document.createElement('div');
    n.className = 'toast';
    n.dataset.det = x.id;
    n.innerHTML = `<span class="stripe" style="background:var(--sev-${esc(x.severity)})"></span>
      <div><div class="tt">${sevBadge(x.severity)} <span>${esc(x.name)}</span></div>
      <div class="tb">${esc(x.host || '')} · ${esc(x.rule_id)} · level ${esc(x.level)}${x.message ? ' · ' + esc(trunc(x.message, 160)) : ''}</div></div>
      <button class="x" aria-label="Dismiss">×</button>`;
    host.appendChild(n);
    setTimeout(() => dismiss(n), 9000);
  });
  if (list.length > 3) toastMsg(`+${list.length - 3} more new alerts`, 'hunting');
  while (host.children.length > 5) host.firstElementChild.remove();
}

function toastMsg(text, page) {
  const n = document.createElement('div');
  n.className = 'toast';
  if (page) n.dataset.go = page;
  n.innerHTML = `<span class="stripe" style="background:var(--border-strong)"></span><div><div class="tb" style="margin:0">${esc(text)}</div></div><button class="x" aria-label="Dismiss">×</button>`;
  $('#toasts').appendChild(n);
  setTimeout(() => dismiss(n), 6000);
}
function dismiss(n) {
  if (!n || !n.parentNode) return;
  n.classList.add('out');
  setTimeout(() => n.remove(), 260);
}

const typing = () => { const a = document.activeElement; return a && ['INPUT', 'TEXTAREA', 'SELECT'].includes(a.tagName) && a.closest('.main'); };

// ============================================================== events
function closeMenus() { $$('.dropdown.open').forEach((m) => m.classList.remove('open')); }

document.addEventListener('click', async (e) => {
  const t = e.target;
  if (!t.closest('.menu-wrap')) closeMenus();
  const x = t.closest('.toast .x');
  if (x) { e.stopPropagation(); dismiss(x.closest('.toast')); return; }
  const el = t.closest('[data-hunt],[data-hunt-sev],[data-discover],[data-go],[data-det],[data-inc],[data-tech],[data-rule],[data-inc-tab],[data-table-for],[data-inc-status],[data-inc-save],[data-inc-assign],[data-chip-hunt],[data-chip-disc],[data-clear-hunt],[data-clear-disc],[data-ev],[data-fim]');
  if (!el) return;
  const ds = el.dataset;
  if (el.tagName === 'A' && !el.getAttribute('href')) e.preventDefault();
  try {
    if (ds.hunt !== undefined) { closeMenus(); goHunt(ds.hunt); }
    else if (ds.huntSev !== undefined) goHunt('', ds.huntSev);
    else if (ds.discover !== undefined) goDiscover(ds.discover);
    else if (ds.chipHunt !== undefined) { $('#hq').value = ds.chipHunt; runHunt(); }
    else if (ds.clearHunt !== undefined) { $('#hq').value = ''; $('#hSev').value = ''; runHunt(); }
    else if (ds.chipDisc !== undefined) { $('#dq').value = ds.chipDisc; runDiscover(); }
    else if (ds.clearDisc !== undefined) { $('#dq').value = ''; runDiscover(); }
    else if (ds.det !== undefined) { closeMenus(); if (el.classList.contains('toast')) dismiss(el); await openDetection(+ds.det); }
    else if (ds.inc !== undefined) await openIncident(+ds.inc);
    else if (ds.tech !== undefined) await openTechnique(ds.tech);
    else if (ds.rule !== undefined) { closeDrawer(); S.rules.q = ds.rule; $('#rq').value = ds.rule; go('rules'); }
    else if (ds.incTab !== undefined) { S.inc.status = ds.incTab; refresh(); }
    else if (ds.tableFor !== undefined) {
      const id = ds.tableFor;
      if (S.tableMode.has(id)) { S.tableMode.delete(id); el.textContent = 'Table'; refresh(true); }
      else { S.tableMode.add(id); el.textContent = 'Chart'; $('#' + id).innerHTML = Charts.tableFor(id); }
    }
    else if (ds.incStatus !== undefined) await setIncident(+ds.id, { status: ds.incStatus });
    else if (ds.incSave !== undefined) {
      if (await setIncident(+ds.incSave, { notes: $('#incNotes').value }, false)) $('#incSaved').textContent = 'saved ✓';
    }
    else if (ds.incAssign !== undefined) await setIncident(+ds.incAssign, { assignee: (S.me && S.me.user) || 'admin' });
    else if (ds.ev !== undefined) {
      const ev = S.disc.rows[+ds.ev];
      if (ev) { if (S.disc.open.has(ev.id)) S.disc.open.delete(ev.id); else S.disc.open.add(ev.id); drawDiscover(); }
    }
    else if (ds.fim !== undefined) {
      const ev = S.fim.events[+ds.fim];
      if (ev) { if (S.fim.open.has(ev.id)) S.fim.open.delete(ev.id); else S.fim.open.add(ev.id); loadFim(); }
    }
    else if (ds.go !== undefined) {
      closeMenus();
      if (el.classList.contains('toast')) dismiss(el);
      if (ds.q !== undefined && ds.go === 'hunting') goHunt(ds.q);
      else go(ds.go);
    }
  } catch (err) {
    if (err.message !== 'login required') toastMsg(err.message);
  }
});

function runDiscover() {
  S.disc.q = $('#dq').value.trim();
  S.disc.offset = 0;
  S.disc.open.clear();
  history.replaceState(null, '', '#/discover?' + new URLSearchParams({ q: S.disc.q }));
  refresh();
}

function bindControls() {
  $('#range').value = S.range;
  if (!$('#range').value) { S.range = '86400'; $('#range').value = S.range; }
  $('#range').addEventListener('change', () => {
    S.range = $('#range').value;
    store.set('range', S.range);
    S.hunt.offset = 0; S.disc.offset = 0; S.mitre = null;
    refresh();
  });
  $('#auto').checked = S.auto;
  $('#auto').addEventListener('change', () => { S.auto = $('#auto').checked; store.set('auto', S.auto ? '1' : '0'); });
  $('#refreshBtn').addEventListener('click', () => refresh());
  $('#themeBtn').addEventListener('click', () => {
    const cur = document.documentElement.dataset.theme || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
    const next = cur === 'dark' ? 'light' : 'dark';
    document.documentElement.dataset.theme = next;
    store.set('theme', next);
  });
  $('#navToggle').addEventListener('click', () => {
    if (innerWidth <= 1000) document.body.classList.toggle('nav-open');
    else { document.body.classList.toggle('nav-mini'); store.set('navmini', document.body.classList.contains('nav-mini') ? '1' : '0'); }
  });
  if (store.get('navmini', '0') === '1') document.body.classList.add('nav-mini');
  $('#scrim').addEventListener('click', () => document.body.classList.remove('nav-open'));
  $('#bellBtn').addEventListener('click', (e) => {
    e.stopPropagation();
    const open = !$('#bellMenu').classList.contains('open');
    closeMenus();
    if (open) { $('#bellMenu').classList.add('open'); S.unread = 0; updateBell(); }
  });
  $('#userBtn').addEventListener('click', (e) => {
    e.stopPropagation();
    const open = !$('#userMenu').classList.contains('open');
    closeMenus();
    if (open) $('#userMenu').classList.add('open');
  });
  $('#logoutBtn').addEventListener('click', async () => {
    try { await post('/api/logout'); } catch (e) { /* ignore */ }
    location.replace('/login');
  });
  $('#drawerClose').addEventListener('click', closeDrawer);
  $('#drawerScrim').addEventListener('click', closeDrawer);
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') { closeDrawer(); closeMenus(); document.body.classList.remove('nav-open'); }
    if (e.key === '/' && !typing() && !drawerOpen()) {
      const box = S.page === 'hunting' ? $('#hq') : S.page === 'discover' ? $('#dq') : null;
      if (box) { e.preventDefault(); box.focus(); }
    }
  });
  $('#hGo').addEventListener('click', runHunt);
  $('#hq').addEventListener('keydown', (e) => { if (e.key === 'Enter') runHunt(); });
  $('#hSev').addEventListener('change', runHunt);
  $('#dGo').addEventListener('click', runDiscover);
  $('#dq').addEventListener('keydown', (e) => { if (e.key === 'Enter') runDiscover(); });
  let iTimer = null;
  $('#iq').addEventListener('input', () => { clearTimeout(iTimer); iTimer = setTimeout(() => { S.inc.q = $('#iq').value.trim(); refresh(); }, 300); });
  $('#iSev').addEventListener('change', () => { S.inc.sev = $('#iSev').value; refresh(); });
  $('#rq').addEventListener('input', () => { S.rules.q = $('#rq').value; drawRules(); });
  $('#rModule').addEventListener('change', () => { S.rules.module = $('#rModule').value; drawRules(); });
  $('#rSev').addEventListener('change', () => { S.rules.sev = $('#rSev').value; drawRules(); });
  $('#mHide').addEventListener('change', drawMatrix);
  $('#pwForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const msg = $('#pwMsg');
    if ($('#pwNew').value !== $('#pwNew2').value) { msg.textContent = 'The new passwords do not match.'; return; }
    try {
      await post('/api/password', { current: $('#pwCur').value, new: $('#pwNew').value });
      msg.textContent = 'Password changed ✓';
      $('#pwForm').reset();
    } catch (err) { msg.textContent = err.message; }
  });
  let rTimer = null;
  addEventListener('resize', () => { clearTimeout(rTimer); rTimer = setTimeout(() => refresh(true), 250); });
  addEventListener('hashchange', route);
}

async function init() {
  renderNav();
  bindControls();
  try {
    S.me = await api('/api/me');
    const name = S.me.user || 'admin';
    $('#userName').textContent = name;
    $('#userMenuName').textContent = name;
    $('#avatar').textContent = name.slice(0, 1).toUpperCase();
    $('#userMenuHost').textContent = `${S.me.hostname} · ${S.me.ip || ''}`;
    $('#navFoot').textContent = `${S.me.name} ${S.me.version}`;
    if (!S.me.auth) $('#logoutBtn').classList.add('hidden');
  } catch (e) { /* redirected to /login */ }
  updateBell();
  route();
  poll();
  setInterval(poll, 3000);
  setInterval(() => { if (S.auto && !drawerOpen() && !document.hidden && !typing()) refresh(true); }, 15000);
}

init();
