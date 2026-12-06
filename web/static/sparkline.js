// Renders 30-day SVG sparklines from /admin/charts.json using stroke="currentColor".
(function () {
  'use strict';
  const sparks = document.querySelectorAll('svg.spark');
  if (!sparks.length) return;

  fetch('/admin/charts.json', { credentials: 'same-origin' })
    .then(r => r.ok ? r.json() : null)
    .then(data => {
      if (!data || !Array.isArray(data.rows) || data.rows.length === 0) return;
      sparks.forEach(svg => draw(svg, data.rows, svg.dataset.metric));
    })
    .catch(() => {});

  function draw(svg, rows, metric) {
    const w = +svg.getAttribute('width');
    const h = +svg.getAttribute('height');
    const pad = 2;
    const n = rows.length;
    const vals = new Array(n);
    let min = Infinity;
    let max = -Infinity;
    for (let i = 0; i < n; i++) {
      const v = +rows[i][metric] || 0;
      vals[i] = v;
      if (v < min) min = v;
      if (v > max) max = v;
    }
    const range = (max - min) || 1;
    const stepX = (w - 2 * pad) / Math.max(n - 1, 1);
    const pts = vals.map((v, i) => [
      (pad + i * stepX).toFixed(1),
      (h - pad - ((v - min) / range) * (h - 2 * pad)).toFixed(1),
    ]);

    const ns = 'http://www.w3.org/2000/svg';
    const frag = document.createDocumentFragment();
    const base = h - pad;

    const area = document.createElementNS(ns, 'path');
    area.setAttribute(
      'd',
      `M ${pts[0][0]} ${base} L ` +
      pts.map(p => `${p[0]} ${p[1]}`).join(' L ') +
      ` L ${pts[n - 1][0]} ${base} Z`
    );
    area.setAttribute('fill', 'currentColor');
    area.setAttribute('opacity', '0.12');
    frag.appendChild(area);

    const line = document.createElementNS(ns, 'path');
    line.setAttribute('d', 'M ' + pts.map(p => `${p[0]} ${p[1]}`).join(' L '));
    line.setAttribute('fill', 'none');
    line.setAttribute('stroke', 'currentColor');
    line.setAttribute('stroke-width', '1.5');
    line.setAttribute('stroke-linejoin', 'round');
    line.setAttribute('stroke-linecap', 'round');
    frag.appendChild(line);

    const last = pts[n - 1];
    const dot = document.createElementNS(ns, 'circle');
    dot.setAttribute('cx', last[0]);
    dot.setAttribute('cy', last[1]);
    dot.setAttribute('r', '2');
    dot.setAttribute('fill', 'currentColor');
    frag.appendChild(dot);

    svg.appendChild(frag);
  }
})();
