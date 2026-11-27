'use strict';
/* SentinelSIEM chart kit: small SVG charts with no external libraries, so the
   dashboard works on isolated lab networks. Every chart has a hover tooltip and
   can be swapped for a plain table (Charts.tableFor). Colours come from CSS
   variables so light/dark themes switch automatically. */
const Charts = (() => {
  const esc = (v) => (v === null || v === undefined) ? '' : String(v).replace(/[&<>"']/g,
    (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const fmt = (n) => (Number(n) || 0).toLocaleString();
  const compact = (n) => n >= 10000 ? (n / 1000).toFixed(n >= 100000 ? 0 : 1).replace(/\.0$/, '') + 'K' : fmt(n);
  const tables = {};            // element id -> {cols, rows} for the table view

  // ---------------------------------------------------------------- tooltip
  const tip = () => document.getElementById('tip');
  function showTip(e, html) {
    const t = tip();
    t.innerHTML = html;
    t.style.display = 'block';
    const w = t.offsetWidth, h = t.offsetHeight;
    let x = e.clientX + 14, y = e.clientY + 14;
    if (x + w > innerWidth - 8) x = e.clientX - w - 14;
    if (y + h > innerHeight - 8) y = e.clientY - h - 14;
    t.style.left = Math.max(8, x) + 'px';
    t.style.top = Math.max(8, y) + 'px';
  }
  function hideTip() { tip().style.display = 'none'; }

  function niceMax(v) {
    if (v <= 4) return 4;
    const p = Math.pow(10, Math.floor(Math.log10(v)));
    const m = v / p;
    return (m <= 1 ? 1 : m <= 2 ? 2 : m <= 2.5 ? 2.5 : m <= 5 ? 5 : 10) * p;
  }

  function timeLabel(t, bucket, span) {
    const d = new Date(t * 1000);
    if (bucket >= 86400 || span > 3 * 86400) return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
    const hm = d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', hour12: false });
    return span > 86400 ? d.toLocaleDateString(undefined, { day: 'numeric', month: 'short' }) + ' ' + hm : hm;
  }
  function fullTime(t) {
    return new Date(t * 1000).toLocaleString(undefined, { month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false });
  }

  function legend(items) {
    return '<div class="legend">' + items.map((s) => `<span><i style="background:${s.color}"></i>${esc(s.label)}</span>`).join('') + '</div>';
  }

  // Square at the baseline, rounded data end (top).
  function topRounded(x, y, w, h, r) {
    r = Math.max(0, Math.min(r, w / 2, h));
    return `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}Z`;
  }

  /* Stacked columns over time.
     opt = {start, end, bucket, series:[{key,label,color}], rows:[{t, s?, n}], unit, height, onClick(t)} */
  function stacked(el, opt) {
    if (!el) return;
    const series = opt.series;
    const bucket = opt.bucket;
    const start = Math.floor(opt.start / bucket) * bucket;
    const slots = [];
    for (let t = start; t <= opt.end; t += bucket) slots.push({ t, v: {}, total: 0 });
    if (slots.length > 400) slots.splice(0, slots.length - 400);
    const idx = new Map(slots.map((s, i) => [s.t, i]));
    for (const r of opt.rows || []) {
      const i = idx.get(r.t);
      if (i === undefined) continue;
      const key = series.length === 1 ? series[0].key : r.s;
      slots[i].v[key] = (slots[i].v[key] || 0) + r.n;
      slots[i].total += r.n;
    }
    tables[el.id] = {
      cols: ['Time'].concat(series.map((s) => s.label), series.length > 1 ? ['Total'] : []),
      rows: slots.filter((s) => s.total).map((s) => [fullTime(s.t)].concat(series.map((x) => s.v[x.key] || 0), series.length > 1 ? [s.total] : [])),
    };
    const W = Math.max(280, el.clientWidth || 600), H = opt.height || 190;
    const padL = 40, padR = 6, padT = 8, padB = 22;
    const plotW = W - padL - padR, plotH = H - padT - padB;
    const band = plotW / slots.length;
    const barW = Math.max(1, Math.min(24, band * 0.7));
    const max = niceMax(Math.max(1, ...slots.map((s) => s.total)));
    const y = (v) => padT + plotH * (1 - v / max);
    const gap = 2;
    let s = `<svg viewBox="0 0 ${W} ${H}" height="${H}" role="img" aria-label="${esc(opt.unit || 'events')} over time">`;
    [0, max / 2, max].forEach((v) => {
      const yy = Math.round(y(v)) + 0.5;
      s += `<line class="${v ? 'grid-line' : 'base-line'}" x1="${padL}" x2="${W - padR}" y1="${yy}" y2="${yy}"/>`;
      s += `<text class="tick" x="${padL - 7}" y="${yy + 3.5}" text-anchor="end">${compact(Math.round(v))}</text>`;
    });
    const span = opt.end - start;
    const step = Math.max(1, Math.ceil(slots.length / Math.max(2, Math.floor(plotW / 90))));
    slots.forEach((sl, i) => {
      if (i % step === 0) s += `<text class="tick" x="${padL + i * band + band / 2}" y="${H - 6}" text-anchor="middle">${esc(timeLabel(sl.t, bucket, span))}</text>`;
    });
    slots.forEach((sl, i) => {
      const x = padL + i * band + (band - barW) / 2;
      let base = padT + plotH;
      const present = series.filter((ser) => sl.v[ser.key]);
      present.forEach((ser, k) => {
        const h = (sl.v[ser.key] / max) * plotH;
        let top = base - h, hh = h;
        if (k > 0) hh = Math.max(1, h - gap);        // 2px surface gap between segments
        const isTop = k === present.length - 1;
        s += isTop
          ? `<path pointer-events="none" fill="${ser.color}" d="${topRounded(x, top, barW, hh, 4)}"/>`
          : `<rect pointer-events="none" fill="${ser.color}" x="${x}" y="${top}" width="${barW}" height="${hh}"/>`;
        base = top;
      });
      s += `<rect class="hit" data-i="${i}" x="${padL + i * band}" y="${padT}" width="${band}" height="${plotH}"/>`;
    });
    s += '</svg>';
    el.innerHTML = (series.length > 1 ? legend(series) : '') + s;
    el.querySelectorAll('.hit').forEach((r) => {
      const sl = slots[+r.dataset.i];
      r.addEventListener('mousemove', (e) => {
        let html = `<div class="tt-h">${esc(fullTime(sl.t))}</div>`;
        if (series.length > 1) {
          html += series.slice().reverse().map((ser) => `<div class="tt-r"><i style="background:${ser.color}"></i><span>${esc(ser.label)}</span><b>${fmt(sl.v[ser.key] || 0)}</b></div>`).join('');
          html += `<div class="tt-r"><span></span><span>Total</span><b>${fmt(sl.total)}</b></div>`;
        } else {
          html += `<b>${fmt(sl.total)}</b> ${esc(opt.unit || '')}`;
        }
        showTip(e, html);
      });
      r.addEventListener('mouseleave', hideTip);
      if (opt.onClick) r.addEventListener('click', () => { hideTip(); opt.onClick(sl.t, sl.t + bucket); });
    });
    if (!slots.some((x) => x.total)) {
      el.insertAdjacentHTML('beforeend', `<div class="empty" style="position:absolute;inset:auto 0 40% 0;padding:0">No ${esc(opt.unit || 'data')} in this time range</div>`);
    }
  }

  /* Donut. rows=[{label, value, color, key}] */
  function donut(el, rows, opt = {}) {
    if (!el) return;
    rows = rows.filter((r) => r.value > 0);
    tables[el.id] = { cols: ['Item', 'Count'], rows: rows.map((r) => [r.label, r.value]) };
    const total = rows.reduce((a, r) => a + r.value, 0);
    if (!total) { el.innerHTML = `<div class="empty">${esc(opt.empty || 'No data in this time range')}</div>`; return; }
    const R = 70, r0 = 46, C = 75;
    let a0 = -Math.PI / 2, paths = '';
    rows.forEach((row, i) => {
      const frac = row.value / total;
      const a1 = a0 + frac * Math.PI * 2;
      if (rows.length === 1) {
        paths += `<path class="slice" data-i="${i}" fill="${row.color}" fill-rule="evenodd" d="M${C - R},${C}a${R},${R} 0 1,0 ${2 * R},0a${R},${R} 0 1,0 ${-2 * R},0M${C - r0},${C}a${r0},${r0} 0 1,1 ${2 * r0},0a${r0},${r0} 0 1,1 ${-2 * r0},0"/>`;
      } else {
        const large = a1 - a0 > Math.PI ? 1 : 0;
        const p = (ang, rad) => `${C + rad * Math.cos(ang)},${C + rad * Math.sin(ang)}`;
        paths += `<path class="slice" data-i="${i}" fill="${row.color}" d="M${p(a0, R)}A${R},${R} 0 ${large} 1 ${p(a1, R)}L${p(a1, r0)}A${r0},${r0} 0 ${large} 0 ${p(a0, r0)}Z"/>`;
      }
      a0 = a1;
    });
    const svg = `<svg viewBox="0 0 150 150" role="img" aria-label="${esc(opt.label || 'distribution')}">${paths}
      <text class="center-v" x="75" y="78" text-anchor="middle">${esc(compact(total))}</text>
      <text class="center-l" x="75" y="94" text-anchor="middle">${esc(opt.center || 'total')}</text></svg>`;
    const leg = '<div class="donut-legend">' + rows.map((row, i) => `<div class="it" data-i="${i}"><i style="background:${row.color}"></i>
      <span class="k" title="${esc(row.label)}">${esc(row.label)}</span><span class="n">${fmt(row.value)}</span><span class="p">${Math.round(row.value / total * 100)}%</span></div>`).join('') + '</div>';
    el.innerHTML = `<div class="donut-wrap">${svg}${leg}</div>`;
    el.querySelectorAll('[data-i]').forEach((node) => {
      const row = rows[+node.dataset.i];
      node.addEventListener('mousemove', (e) => showTip(e, `<div class="tt-h">${esc(row.label)}</div><b>${fmt(row.value)}</b> ${esc(opt.unit || '')} · ${Math.round(row.value / total * 100)}%`));
      node.addEventListener('mouseleave', hideTip);
      if (opt.onClick) node.addEventListener('click', () => { hideTip(); opt.onClick(row); });
    });
  }

  /* Horizontal bars. rows=[{k, n, color?, label?(html)}] */
  function hbars(el, rows, opt = {}) {
    if (!el) return;
    tables[el.id] = { cols: ['Item', 'Count'], rows: (rows || []).map((r) => [r.k, r.n]) };
    if (!rows || !rows.length) { el.innerHTML = `<div class="empty">${esc(opt.empty || 'No data in this time range')}</div>`; return; }
    const max = Math.max(...rows.map((r) => r.n));
    el.innerHTML = rows.map((r, i) => `<div class="hbar ${opt.onClick ? 'click' : ''}" data-i="${i}">
      <div class="k" title="${esc(r.k)}">${r.label || esc(r.k ?? '(none)')}</div>
      <div class="track"><div class="fill" style="width:${Math.max(1, r.n / max * 100)}%;background:${r.color || 'var(--cat-1)'}"></div></div>
      <div class="n">${fmt(r.n)}</div></div>`).join('');
    el.querySelectorAll('.hbar').forEach((d) => {
      const r = rows[+d.dataset.i];
      d.addEventListener('mousemove', (e) => showTip(e, `<div class="tt-h">${esc(r.k ?? '(none)')}</div><b>${fmt(r.n)}</b> ${esc(opt.unit || '')}`));
      d.addEventListener('mouseleave', hideTip);
      if (opt.onClick) d.addEventListener('click', () => { hideTip(); opt.onClick(r); });
    });
  }

  // Table view of whatever chart was last drawn into element `id`.
  function tableFor(id) {
    const t = tables[id];
    if (!t || !t.rows.length) return '<div class="empty">No data</div>';
    return `<div class="chart-table"><table class="tbl"><thead><tr>${t.cols.map((c, i) => `<th class="${i ? 'num' : ''}">${esc(c)}</th>`).join('')}</tr></thead><tbody>` +
      t.rows.map((r) => `<tr>${r.map((v, i) => `<td class="${i ? 'num' : ''}">${esc(typeof v === 'number' ? fmt(v) : v)}</td>`).join('')}</tr>`).join('') + '</tbody></table></div>';
  }

  return { stacked, donut, hbars, legend, tableFor, showTip, hideTip, esc, fmt, compact };
})();
