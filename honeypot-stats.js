/**
 * Honeypot Statistics — reads stats/stats.json from github.com/seckid/logs
 * and renders charts/tables. Aggregation is done server-side by
 * generate_and_upload_stats.py on threatapp-01 (updated hourly).
 */

const STATS_RAW_URL =
  'https://raw.githubusercontent.com/seckid/logs/main/stats/stats.json';
const BRIEFING_RAW_URL =
  'https://raw.githubusercontent.com/seckid/logs/main/reports/briefing.json';

const COLOURS = [
  '#3b82f6', '#8b5cf6', '#10b981', '#f59e0b',
  '#ef4444', '#06b6d4', '#ec4899', '#84cc16',
  '#6366f1', '#14b8a6', '#f97316', '#a855f7',
];

const SOURCE_COLOURS = {
  fortipot: '#3b82f6',
  centrestackpot: '#8b5cf6',
  sharepointpot: '#ef4444',
  ivantipot: '#f59e0b',
  bigippot: '#06b6d4',
  front: '#10b981',
  rdppot: '#14b8a6',
  sshppot: '#a855f7',
  sshpot: '#a855f7',
  unknown: '#6b7280',
};

const SEVERITY_COLOURS = {
  critical: '#ef4444',
  high: '#f97316',
  medium: '#f59e0b',
  low: '#10b981',
  unknown: '#6b7280',
};

const IP_CHIP_LIMIT = 5;
const CHART_GRID = 'rgba(45,55,72,.4)';
const CHART_TICK = '#9ca3af';

function honeypotBaseName(name) {
  if (!name) return 'unknown';
  const raw = String(name).trim();
  const base = raw.split(':')[0].trim().toLowerCase();
  return base || 'unknown';
}

function sourceColour(name) {
  const base = honeypotBaseName(name);
  if (SOURCE_COLOURS[base]) return SOURCE_COLOURS[base];
  let hash = 0;
  for (let i = 0; i < base.length; i++) {
    hash = ((hash << 5) - hash + base.charCodeAt(i)) | 0;
  }
  return COLOURS[Math.abs(hash) % COLOURS.length];
}

const _charts = {};
function makeChart(id, config) {
  const ctx = document.getElementById(id);
  if (!ctx) return null;
  if (_charts[id]) _charts[id].destroy();
  _charts[id] = new Chart(ctx, config);
  return _charts[id];
}

function countryFlag(code) {
  if (!code || code.length !== 2) return '';
  const lower = code.toLowerCase();
  return `<img src="https://flagcdn.com/16x12/${lower}.png"
               srcset="https://flagcdn.com/32x24/${lower}.png 2x"
               width="16" height="12"
               alt="${escHtml(code.toUpperCase())}"
               style="vertical-align:middle;margin-right:4px;border-radius:2px">`;
}

function escHtml(s) {
  if (!s) return '';
  return String(s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;')
    .replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function fmtNum(n) {
  return Number(n || 0).toLocaleString();
}

function truncateLabel(s, max = 42) {
  const t = String(s || '');
  return t.length > max ? `${t.slice(0, max - 1)}…` : t;
}

function show(id, visible) {
  const el = typeof id === 'string' ? document.getElementById(id) : id;
  if (el) el.classList.toggle('hidden', !visible);
}

const HTTP_VERBS = new Set([
  'GET', 'POST', 'HEAD', 'PUT', 'DELETE', 'PATCH', 'OPTIONS',
  'CONNECT', 'PROPFIND', 'PROPPATCH', 'MKCOL', 'COPY', 'MOVE',
  'LOCK', 'UNLOCK', 'TRACE', 'PRI', 'SSH',
]);

function axisOpts(horizontal = false) {
  const valueAxis = {
    beginAtZero: true,
    grid: { color: CHART_GRID },
    ticks: { color: CHART_TICK, font: { size: 11 } },
  };
  const catAxis = {
    grid: { display: false },
    afterFit(scale) {
      if (horizontal) scale.width += 20;
    },
    ticks: {
      color: CHART_TICK,
      font: { family: 'JetBrains Mono', size: 11 },
      autoSkip: true,
      maxRotation: horizontal ? 0 : 40,
      minRotation: 0,
    },
  };
  return horizontal
    ? { x: valueAxis, y: catAxis }
    : { x: catAxis, y: valueAxis };
}

function legendOpts(position) {
  return {
    position,
    labels: {
      color: CHART_TICK,
      boxWidth: 10,
      padding: 10,
      font: { size: 11 },
      usePointStyle: true,
      pointStyle: 'rect',
    },
  };
}

function topPlusOther(entries, limit) {
  const head = entries.slice(0, limit);
  const rest = entries.slice(limit).reduce((sum, [, value]) => sum + (Number(value) || 0), 0);
  if (rest > 0) head.push(['Other', rest]);
  return head;
}

function countsByBase(pairs) {
  const totals = {};
  for (const [name, value] of pairs) {
    const base = honeypotBaseName(name);
    totals[base] = (totals[base] || 0) + (Number(value) || 0);
  }
  return Object.entries(totals).sort((a, b) => b[1] - a[1]);
}

async function fetchStats() {
  const url = `${STATS_RAW_URL}?t=${Date.now()}`;
  const res = await fetch(url, { cache: 'no-store' });
  if (!res.ok) {
    if (res.status === 404) {
      throw new Error('stats.json not found — the first hourly upload may not have run yet.');
    }
    throw new Error(`HTTP ${res.status} fetching stats.json`);
  }
  return res.json();
}

function filterDays(eventsPerDay, days) {
  if (!eventsPerDay) return {};
  const allDays = Object.keys(eventsPerDay).sort();
  if (days === 'all') return eventsPerDay;
  const n = parseInt(days, 10);
  const cutoff = new Date();
  cutoff.setDate(cutoff.getDate() - n);
  const cutStr = cutoff.toISOString().slice(0, 10);
  const filtered = {};
  for (const d of allDays) {
    if (d >= cutStr) filtered[d] = eventsPerDay[d];
  }
  return filtered;
}

/** Prefer server `events_by_country`; else roll up from ASN event_count. */
function countryEventCounts(stats) {
  if (stats.events_by_country && typeof stats.events_by_country === 'object') {
    return Object.entries(stats.events_by_country)
      .map(([country, count]) => ({ country, count: Number(count) || 0 }))
      .filter((r) => r.country && r.count > 0)
      .sort((a, b) => b.count - a.count);
  }
  const map = {};
  for (const a of stats.top_asns || []) {
    const c = (a.country || '??').toUpperCase();
    map[c] = (map[c] || 0) + (Number(a.event_count) || 0);
  }
  return Object.entries(map)
    .map(([country, count]) => ({ country, count }))
    .sort((a, b) => b.count - a.count);
}

/** Prefer server `cve_severity_counts`; else roll up from attempts. */
function severityCounts(stats) {
  if (stats.cve_severity_counts && typeof stats.cve_severity_counts === 'object') {
    return Object.entries(stats.cve_severity_counts)
      .map(([severity, count]) => ({ severity, count: Number(count) || 0 }))
      .filter((r) => r.count > 0)
      .sort((a, b) => b.count - a.count);
  }
  const map = {};
  for (const c of stats.cve_attempts || []) {
    const sev = (c.severity || 'Unknown').trim() || 'Unknown';
    map[sev] = (map[sev] || 0) + (Number(c.count) || 0);
  }
  return Object.entries(map)
    .map(([severity, count]) => ({ severity, count }))
    .sort((a, b) => b.count - a.count);
}

function peakDay(eventsPerDay) {
  let bestDay = null;
  let bestTotal = 0;
  for (const [day, row] of Object.entries(eventsPerDay || {})) {
    const total = Number(row.total != null ? row.total : Object.entries(row)
      .filter(([k]) => k !== 'total')
      .reduce((s, [, v]) => s + (Number(v) || 0), 0));
    if (total > bestTotal) {
      bestTotal = total;
      bestDay = day;
    }
  }
  return { day: bestDay, total: bestTotal };
}

function renderSummary(stats) {
  const el = document.getElementById('summary-grid');
  if (!el) return;

  const daysWithData = Object.keys(stats.events_per_day || {}).length;
  const honeypotCount = (stats.honeypots || []).length;
  const cves = stats.cve_attempts || [];
  const cveAttempts = cves.reduce((s, c) => s + (Number(c.count) || 0), 0);
  const criticalCves = cves.filter((c) => String(c.severity || '').toLowerCase() === 'critical').length;
  const peak = peakDay(stats.events_per_day);
  const countries = countryEventCounts(stats);
  const asns = stats.top_asns || [];
  const topAsn = asns[0];
  const asnEvents = asns.reduce((s, a) => s + (Number(a.event_count) || 0), 0);
  const topAsnShare = topAsn && asnEvents
    ? `${Math.round((topAsn.event_count / asnEvents) * 100)}%`
    : '—';

  const methods = stats.method_counts || {};
  const methodTotal = Object.values(methods).reduce((s, v) => s + (Number(v) || 0), 0);
  const getCount = Number(methods.GET || 0);
  const getShare = methodTotal ? `${Math.round((getCount / methodTotal) * 100)}%` : '—';

  const cards = [
    ['Total events', fmtNum(stats.total_events)],
    ['Unique IPs', fmtNum(stats.unique_ips)],
    ['Active honeypots', fmtNum(honeypotCount)],
    ['Days with data', fmtNum(daysWithData)],
    ['Peak day volume', peak.day ? fmtNum(peak.total) : '—', peak.day || 'No peak yet', true],
    ['CVE IDs / attempts', `${fmtNum(cves.length)} / ${fmtNum(cveAttempts)}`, null, true],
    ['Critical CVEs', fmtNum(criticalCves)],
    ['ASNs observed', fmtNum(asns.length)],
    ['Top ASN share', topAsn ? `${escHtml(topAsn.asn)} · ${topAsnShare}` : '—', topAsn?.name || null, true],
    ['GET share', getShare],
    ['Countries (ASN)', fmtNum(countries.length)],
  ];

  el.innerHTML = cards.map(([label, value, title, small]) => `
    <div class="summary-card"${title ? ` title="${escHtml(title)}"` : ''}>
      <span class="summary-value${small ? ' sm' : ''}">${value}</span>
      <span class="summary-label">${escHtml(label)}</span>
    </div>`).join('');
}

function renderMeta(stats) {
  const el = document.getElementById('meta-line');
  if (!el) return;
  const ts = stats.generated_at
    ? new Date(stats.generated_at).toUTCString()
    : 'unknown';
  const honeypots = (stats.honeypots || []).map((h) =>
    `<span class="badge badge-source">${escHtml(h)}</span>`).join(' ');
  el.innerHTML = `Stats generated: ${escHtml(ts)} &nbsp;|&nbsp; Honeypots: ${honeypots || '—'} &nbsp;|&nbsp;
    Source: <a href="https://github.com/seckid/logs/blob/main/stats/stats.json" target="_blank" rel="noopener">seckid/logs/stats/stats.json</a>`;
}

function renderTrafficChart(eventsPerDay) {
  const days = Object.keys(eventsPerDay || {}).sort();
  if (!days.length) return;

  const byDay = {};
  const totals = {};
  for (const day of days) {
    byDay[day] = {};
    for (const [name, value] of Object.entries(eventsPerDay[day] || {})) {
      if (name === 'total') continue;
      const base = honeypotBaseName(name);
      const count = Number(value) || 0;
      byDay[day][base] = (byDay[day][base] || 0) + count;
      totals[base] = (totals[base] || 0) + count;
    }
  }
  const ranked = Object.entries(totals).sort((a, b) => b[1] - a[1]);
  const keep = ranked.slice(0, 8).map(([name]) => name);
  const keepSet = new Set(keep);
  const hasOther = ranked.length > keep.length;

  const datasets = keep.map((src) => ({
    label: src,
    data: days.map((day) => byDay[day][src] || 0),
    borderColor: sourceColour(src),
    backgroundColor: sourceColour(src),
    borderWidth: 2,
    pointRadius: 0,
    pointHoverRadius: 4,
    tension: 0.25,
    fill: false,
  }));
  if (hasOther) {
    datasets.push({
      label: 'Other',
      data: days.map((day) => Object.entries(byDay[day])
        .filter(([name]) => !keepSet.has(name))
        .reduce((sum, [, value]) => sum + value, 0)),
      borderColor: '#6b7280',
      backgroundColor: '#6b7280',
      borderWidth: 1.5,
      pointRadius: 0,
      tension: 0.25,
      fill: false,
    });
  }
  datasets.push({
    label: 'Total',
    data: days.map((day) => {
      const row = eventsPerDay[day] || {};
      if (row.total != null) return Number(row.total) || 0;
      return Object.values(byDay[day]).reduce((sum, value) => sum + value, 0);
    }),
    borderColor: '#e2e8f0',
    backgroundColor: 'transparent',
    borderWidth: 2,
    borderDash: [6, 4],
    pointRadius: 0,
    tension: 0.2,
    fill: false,
  });

  makeChart('chart-traffic', {
    type: 'line',
    data: { labels: days, datasets },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      interaction: { mode: 'index', intersect: false },
      plugins: { legend: legendOpts('bottom') },
      scales: {
        x: {
          grid: { color: CHART_GRID },
          ticks: { color: CHART_TICK, maxRotation: 0, autoSkip: true, maxTicksLimit: 8 },
        },
        y: { beginAtZero: true, grid: { color: CHART_GRID }, ticks: { color: CHART_TICK } },
      },
    },
  });
}

function renderSourcesChart(totals) {
  const entries = topPlusOther(countsByBase(Object.entries(totals || {})), 8);
  if (!entries.length) return;
  makeChart('chart-sources', {
    type: 'doughnut',
    data: {
      labels: entries.map(([name]) => name),
      datasets: [{
        data: entries.map(([, value]) => value),
        backgroundColor: entries.map(([name]) => name === 'Other' ? '#6b7280' : sourceColour(name)),
        borderColor: '#141b2d',
        borderWidth: 2,
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      cutout: '58%',
      plugins: {
        legend: legendOpts('right'),
        tooltip: { callbacks: { label: (item) => ` ${item.label}: ${item.parsed.toLocaleString()}` } },
      },
    },
  });
}

function renderMethodsChart(methods) {
  const counts = {};
  for (const [name, value] of Object.entries(methods || {})) {
    const key = HTTP_VERBS.has(String(name).trim().toUpperCase())
      ? String(name).trim().toUpperCase()
      : 'OTHER';
    counts[key] = (counts[key] || 0) + (Number(value) || 0);
  }
  const entries = Object.entries(counts).sort((a, b) => b[1] - a[1]);
  if (!entries.length) return;
  makeChart('chart-methods', {
    type: 'bar',
    data: {
      labels: entries.map(([name]) => name),
      datasets: [{
        label: 'Count',
        data: entries.map(([, value]) => value),
        backgroundColor: entries.map(([name], index) => (
          name === 'OTHER' ? '#6b7280' : COLOURS[index % COLOURS.length]
        )),
        borderWidth: 0,
        maxBarThickness: 36,
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: axisOpts(false),
    },
  });
}

function renderCountriesChart(stats) {
  const ranked = countryEventCounts(stats).map((row) => [row.country, row.count]);
  const rows = topPlusOther(ranked, 8);
  if (!rows.length) return;
  makeChart('chart-countries', {
    type: 'doughnut',
    data: {
      labels: rows.map(([name]) => name),
      datasets: [{
        data: rows.map(([, value]) => value),
        backgroundColor: rows.map(([name], index) => (
          name === 'Other' ? '#6b7280' : COLOURS[index % COLOURS.length]
        )),
        borderColor: '#141b2d',
        borderWidth: 2,
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      cutout: '58%',
      plugins: {
        legend: legendOpts('right'),
        tooltip: { callbacks: { label: (item) => ` ${item.label}: ${item.parsed.toLocaleString()}` } },
      },
    },
  });
}

function renderCvesChart(cves) {
  const top = [...(cves || [])].sort((a, b) => b.count - a.count).slice(0, 12);
  if (!top.length) return;
  makeChart('chart-cves', {
    type: 'bar',
    data: {
      labels: top.map((c) => c.cve),
      datasets: [{
        label: 'Attempts',
        data: top.map((c) => c.count),
        backgroundColor: top.map((c) => severityColour(c.severity) + 'cc'),
        borderWidth: 0,
      }],
    },
    options: {
      indexAxis: 'y',
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: axisOpts(true),
    },
  });
}

function renderSeverityChart(stats) {
  const rows = severityCounts(stats);
  if (!rows.length) return;
  makeChart('chart-severity', {
    type: 'doughnut',
    data: {
      labels: rows.map((r) => r.severity),
      datasets: [{
        data: rows.map((r) => r.count),
        backgroundColor: rows.map((r) =>
          SEVERITY_COLOURS[String(r.severity).toLowerCase()] || SEVERITY_COLOURS.unknown),
        borderColor: '#141b2d',
        borderWidth: 2,
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      cutout: '58%',
      plugins: {
        legend: legendOpts('right'),
        tooltip: { callbacks: { label: (item) => ` ${item.label}: ${item.parsed.toLocaleString()}` } },
      },
    },
  });
}

function renderAsnsChart(asns) {
  const top = (asns || []).slice(0, 15);
  if (!top.length) return;
  makeChart('chart-asns', {
    type: 'bar',
    data: {
      labels: top.map((a) => a.asn || a.name || '?'),
      datasets: [{
        label: 'Events',
        data: top.map((a) => a.event_count),
        backgroundColor: 'rgba(139,92,246,.75)',
        borderColor: 'rgb(139,92,246)',
        borderWidth: 1,
      }],
    },
    options: {
      indexAxis: 'y',
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: axisOpts(true),
    },
  });
}

function renderPathsChart(paths) {
  const top = (paths || []).slice(0, 12);
  if (!top.length) return;
  makeChart('chart-paths', {
    type: 'bar',
    data: {
      labels: top.map((p) => truncateLabel(p.path, 36)),
      datasets: [{
        label: 'Count',
        data: top.map((p) => p.count),
        backgroundColor: 'rgba(6,182,212,.75)',
        borderWidth: 0,
      }],
    },
      options: {
      indexAxis: 'y',
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: { display: false },
        tooltip: {
          callbacks: {
            title: (items) => {
              const i = items[0]?.dataIndex;
              return i != null ? (top[i].path || '') : '';
            },
          },
        },
      },
      scales: axisOpts(true),
    },
  });
}

function renderUserAgentsChart(uas) {
  const top = (uas || []).slice(0, 8);
  if (!top.length) return;
  makeChart('chart-uas', {
    type: 'bar',
    data: {
      labels: top.map((u) => truncateLabel(u.user_agent, 34)),
      datasets: [{
        label: 'Count',
        data: top.map((u) => u.count),
        backgroundColor: 'rgba(236,72,153,.7)',
        borderWidth: 0,
      }],
    },
    options: {
      indexAxis: 'y',
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: { display: false },
        tooltip: {
          callbacks: {
            title: (items) => {
              const i = items[0]?.dataIndex;
              return i != null ? (top[i].user_agent || '') : '';
            },
          },
        },
      },
      scales: axisOpts(true),
    },
  });
}

function renderCredentialsChart(stats) {
  const usernames = stats.top_usernames;
  let labels;
  let data;
  if (Array.isArray(usernames) && usernames.length) {
    const top = usernames.slice(0, 10);
    labels = top.map((u) => truncateLabel(u.username || '(empty)', 24));
    data = top.map((u) => u.count);
  } else {
    const map = {};
    for (const c of stats.top_credentials || []) {
      const u = c.username || '(empty)';
      map[u] = (map[u] || 0) + (Number(c.count) || 0);
    }
    const top = Object.entries(map).sort((a, b) => b[1] - a[1]).slice(0, 10);
    if (!top.length) return;
    labels = top.map(([u]) => truncateLabel(u, 24));
    data = top.map(([, n]) => n);
  }

  makeChart('chart-creds', {
    type: 'bar',
    data: {
      labels,
      datasets: [{
        label: 'Attempts',
        data,
        backgroundColor: 'rgba(245,158,11,.75)',
        borderWidth: 0,
      }],
    },
    options: {
      indexAxis: 'y',
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: axisOpts(true),
    },
  });
}

function renderTable(tableId, rows) {
  const tbody = document.querySelector(`#${tableId} tbody`);
  if (!tbody) return;
  tbody.innerHTML = rows.join('');
}

function severityColour(severity) {
  switch ((severity || '').toLowerCase()) {
    case 'critical': return '#ef4444';
    case 'high': return '#f97316';
    case 'medium': return '#f59e0b';
    case 'low': return '#10b981';
    default: return '#6b7280';
  }
}

function chipList(items, { limit = IP_CHIP_LIMIT, chipClass = 'ip-chip' } = {}) {
  const list = items || [];
  if (!list.length) return '<span style="color:#6b7280">—</span>';
  const shown = list.slice(0, limit);
  const rest = list.length - shown.length;
  const chips = shown.map((v) =>
    `<code class="${chipClass}">${escHtml(v)}</code>`).join('');
  const more = rest > 0
    ? `<span class="chip-more" title="${escHtml(list.slice(limit).join(', '))}">+${rest} more</span>`
    : '';
  return `<div class="chip-row">${chips}${more}</div>`;
}

function renderCves(cves) {
  if (!cves || !cves.length) {
    renderTable('table-cves', ['<tr><td colspan="7" style="color:#6b7280">No CVE attempts recorded.</td></tr>']);
    return;
  }
  renderTable('table-cves', cves.map((c) => {
    const severityBadge = c.severity
      ? `<span style="color:${severityColour(c.severity)};font-weight:600;font-size:.72rem">${escHtml(c.severity)}</span>${c.cvss_score ? ` <span style="color:#9ca3af;font-size:.72rem">(${c.cvss_score})</span>` : ''}`
      : '—';
    return `
    <tr>
      <td><span class="badge badge-cve">${escHtml(c.cve)}</span></td>
      <td class="cell-break" style="font-size:.78rem;color:#d1d5db">
        ${c.description ? escHtml(c.description) : '<span style="color:#6b7280">—</span>'}
      </td>
      <td>${severityBadge}</td>
      <td>${fmtNum(c.count)}</td>
      <td>${(c.sources || []).map((s) => `<span class="badge badge-source">${escHtml(s)}</span>`).join(' ') || '—'}</td>
      <td>${chipList(c.sample_paths, { limit: 5, chipClass: 'path-chip' })}</td>
      <td>${chipList(c.sample_ips, { limit: IP_CHIP_LIMIT, chipClass: 'ip-chip' })}</td>
    </tr>`;
  }));
}

function renderAsnsTable(asns) {
  if (!asns || !asns.length) {
    renderTable('table-asns', ['<tr><td colspan="5" style="color:#6b7280">No ASN data yet.</td></tr>']);
    return;
  }
  renderTable('table-asns', asns.map((a) => `
    <tr>
      <td><code class="ip-chip">${escHtml(a.asn)}</code></td>
      <td>${escHtml(a.name)}</td>
      <td>${countryFlag(a.country)} ${escHtml(a.country)}</td>
      <td>${fmtNum(a.event_count)}</td>
      <td>${fmtNum(a.ip_count)}</td>
    </tr>`));
}

function renderPaths(paths) {
  if (!paths || !paths.length) {
    renderTable('table-paths', ['<tr><td colspan="3" style="color:#6b7280">No path data.</td></tr>']);
    return;
  }
  renderTable('table-paths', paths.map((p) => `
    <tr>
      <td><code class="path-chip">${escHtml(p.path)}</code></td>
      <td><span class="badge badge-source">${escHtml(p.source)}</span></td>
      <td>${fmtNum(p.count)}</td>
    </tr>`));
}

function renderUserAgents(uas) {
  if (!uas || !uas.length) {
    renderTable('table-uas', ['<tr><td colspan="2" style="color:#6b7280">No user agent data.</td></tr>']);
    return;
  }
  renderTable('table-uas', uas.map((u) => `
    <tr>
      <td class="ua-cell">${escHtml(u.user_agent)}</td>
      <td>${fmtNum(u.count)}</td>
    </tr>`));
}

function renderCredentials(creds) {
  if (!creds || !creds.length) {
    renderTable('table-creds', ['<tr><td colspan="3" style="color:#6b7280">No credentials captured.</td></tr>']);
    return;
  }
  renderTable('table-creds', creds.map((c) => `
    <tr>
      <td><code class="ip-chip">${escHtml(c.username)}</code></td>
      <td><code class="ip-chip">${escHtml(c.password)}</code></td>
      <td>${fmtNum(c.count)}</td>
    </tr>`));
}

function sensorBadges(sources) {
  const names = [...new Set((sources || []).map((name) => honeypotBaseName(name)))];
  return names.map((name) => `<span class="badge badge-source">${escHtml(name)}</span>`).join('');
}

function renderBriefing(briefing) {
  const el = document.getElementById('briefing');
  if (!el) return;
  if (!briefing || !briefing.headline) {
    el.innerHTML = '<p class="section-sub">The 7-day briefing has not been published yet.</p>';
    return;
  }
  const note = briefing.narrative
    ? `<p class="briefing-note">${escHtml(briefing.narrative)}</p>`
    : '';
  const cveRows = (briefing.cves || []).map((row) => `
    <tr>
      <td class="mono">${escHtml(row.cve)}</td>
      <td class="num">${fmtNum(row.count)}</td>
      <td>${escHtml(row.severity || '—')}</td>
      <td>${sensorBadges(row.sources)}</td>
    </tr>`).join('');
  const asnRows = (briefing.asns || []).map((row) => `
    <tr>
      <td class="mono">${escHtml(row.asn)}</td>
      <td><span class="name-clip" title="${escHtml(row.name || '')}">${escHtml(row.name || '—')}</span></td>
      <td>${escHtml(row.country || '—')}</td>
      <td class="num">${fmtNum(row.event_count)}</td>
      <td class="num">${fmtNum(row.credential_events)}</td>
      <td class="num">${fmtNum(row.cve_events)}</td>
    </tr>`).join('');
  el.innerHTML = `
    <div class="briefing-kicker">
      <span class="briefing-chip">${fmtNum(briefing.requests)} events</span>
      <span class="briefing-chip">${fmtNum(briefing.period_days)} days</span>
      <span class="briefing-chip">${fmtNum((briefing.cves || []).length)} CVEs</span>
      <span class="briefing-chip">${fmtNum((briefing.asns || []).length)} ASNs</span>
    </div>
    ${note}
    <div class="briefing-grid">
      <div>
        <h3>CVEs</h3>
        <div class="table-wrapper">
          <table class="stats-table">
            <thead><tr><th>CVE</th><th class="num">Matches</th><th>Severity</th><th>Sensors</th></tr></thead>
            <tbody>${cveRows || '<tr><td colspan="4">None in this window</td></tr>'}</tbody>
          </table>
        </div>
      </div>
      <div>
        <h3>ASNs</h3>
        <div class="table-wrapper">
          <table class="stats-table">
            <thead><tr><th>ASN</th><th>Name</th><th>CC</th><th class="num">Events</th><th class="num">Logins</th><th class="num">CVE</th></tr></thead>
            <tbody>${asnRows || '<tr><td colspan="6">None in this window</td></tr>'}</tbody>
          </table>
        </div>
      </div>
    </div>`;
}

async function fetchBriefing() {
  const res = await fetch(`${BRIEFING_RAW_URL}?t=${Date.now()}`, { cache: 'no-store' });
  if (!res.ok) return null;
  return res.json();
}

function renderAll(stats, days) {
  renderMeta(stats);
  renderSummary(stats);

  const filtered = filterDays(stats.events_per_day, days);
  renderTrafficChart(filtered, stats.honeypots);
  renderSourcesChart(stats.totals_by_source);
  renderMethodsChart(stats.method_counts);
  renderCountriesChart(stats);
  renderCvesChart(stats.cve_attempts);
  renderSeverityChart(stats);
  renderAsnsChart(stats.top_asns);
  renderPathsChart(stats.top_paths);
  renderUserAgentsChart(stats.top_user_agents);
  renderCredentialsChart(stats);
  renderCves(stats.cve_attempts);
  renderAsnsTable(stats.top_asns);
  renderPaths(stats.top_paths);
  renderUserAgents(stats.top_user_agents);
  renderCredentials(stats.top_credentials);
}

let _cachedStats = null;

async function runStats() {
  const days = document.getElementById('date-range')?.value || '30';
  const loadBtn = document.getElementById('load-stats');

  show('stats-error', false);
  show('stats-content', false);
  show('stats-loading', true);
  if (loadBtn) loadBtn.disabled = true;

  try {
    if (typeof Chart === 'undefined') {
      throw new Error('Chart.js failed to load — check your connection or ad-blocker.');
    }

    if (!_cachedStats || (loadBtn && !loadBtn._fromCache)) {
      _cachedStats = await fetchStats();
    }

    show('stats-loading', false);
    if (loadBtn) { loadBtn.disabled = false; loadBtn._fromCache = false; }

    if (!_cachedStats || !_cachedStats.total_events) {
      show('stats-error', true);
      document.getElementById('stats-error').innerHTML =
        '<p>Stats file is empty or unavailable. Data is updated hourly from ' +
        '<a href="https://github.com/seckid/logs" target="_blank" rel="noopener">github.com/seckid/logs</a>.</p>';
      return;
    }

    show('stats-content', true);
    let briefing = null;
    try {
      briefing = await fetchBriefing();
    } catch (_err) {
      briefing = null;
    }
    requestAnimationFrame(() => requestAnimationFrame(() => {
      renderAll(_cachedStats, days);
      renderBriefing(briefing);
    }));
  } catch (err) {
    show('stats-loading', false);
    if (loadBtn) { loadBtn.disabled = false; }
    show('stats-error', true);
    document.getElementById('stats-error').innerHTML =
      `<p><strong>Error:</strong> ${escHtml(err.message)}. ` +
      `Stats are pushed hourly to <a href="https://github.com/seckid/logs" ` +
      `target="_blank" rel="noopener">seckid/logs</a> — try again shortly.</p>`;
  }
}

document.addEventListener('DOMContentLoaded', () => {
  document.querySelectorAll('.view-tab').forEach((button) => {
    button.addEventListener('click', () => {
      const view = button.dataset.view;
      document.querySelectorAll('.view-tab').forEach((tab) => {
        const active = tab === button;
        tab.classList.toggle('is-active', active);
        tab.setAttribute('aria-selected', active ? 'true' : 'false');
      });
      show('view-overview', view === 'overview');
      show('view-lists', view === 'lists');
    });
  });

  document.getElementById('load-stats')?.addEventListener('click', () => {
    _cachedStats = null;
    runStats();
  });

  document.getElementById('date-range')?.addEventListener('change', () => {
    if (_cachedStats) {
      const btn = document.getElementById('load-stats');
      if (btn) btn._fromCache = true;
      runStats();
    }
  });

  runStats();
});
