// Live SSE updater for /admin/macs stat cards via /admin/stats/stream.
(function () {
  'use strict';
  if (!window.EventSource) return;

  const METRICS = {
    mac_total: (s) => String(s.total),
    mac_active: (s) => String(s.active),
    revenue_cents: (s) => '¥' + (s.revenue_cents / 100).toFixed(2),
  };

  const nodes = new Map();
  for (const k of Object.keys(METRICS)) {
    const n = document.querySelector(`.stat svg.spark[data-metric="${k}"]`)
      ?.closest('.stat')?.querySelector('.stat-value');
    if (n) nodes.set(k, n);
  }
  if (!nodes.size) return;

  const timers = new Map();

  function update(s) {
    for (const [k, n] of nodes) {
      const val = METRICS[k](s);
      if (n.textContent !== val) {
        n.textContent = val;
        n.style.transition = 'background-color 0.5s';
        n.style.backgroundColor = 'rgba(99,102,241,0.15)';
        clearTimeout(timers.get(k));
        timers.set(k, setTimeout(() => { n.style.backgroundColor = ''; }, 600));
      }
    }
  }

  const es = new EventSource('/admin/stats/stream');
  es.addEventListener('stats', (ev) => {
    try { update(JSON.parse(ev.data)); } catch (_) {}
  });
  es.onerror = () => { /* browser auto-reconnects */ };
  window.addEventListener('pagehide', () => {
    es.close();
    timers.forEach(clearTimeout);
  });
})();
