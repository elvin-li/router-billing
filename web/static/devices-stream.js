// Live device list via SSE; skips updates when EventSource is unavailable.
(function () {
  'use strict';
  if (!window.EventSource) return;

  const tbody = document.querySelector('table.data tbody');
  if (!tbody) return;

  const ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' };
  function esc(s) {
    return String(s || '').replace(/[&<>"]/g, c => ESC[c]);
  }

  function pill(text, cls) {
    return `<span class="pill ${cls}">${text}</span>`;
  }

  function statusCell(d) {
    let out = d.online ? pill('在线', 'active') : pill('离线', 'expired');
    out += ' ';
    if (d.active) out += pill('已授权', 'active');
    else if (d.known) out += pill('已过期', 'expired');
    else out += pill('未授权', 'pending');
    return out;
  }

  // Read CSRF cookie for SSE-rendered action forms.
  function csrfTok() {
    const m = document.cookie.match(/(?:^|; )rb_csrf=([^;]+)/);
    return m ? decodeURIComponent(m[1]) : '';
  }

  function render(devs, tok) {
    if (!devs || devs.length === 0) {
      tbody.innerHTML = `<tr><td colspan="7" class="empty-state">没有发现设备。让设备连接收费 SSID 后等待几秒…</td></tr>`;
      return;
    }
    const safeTok = esc(tok);
    tbody.innerHTML = devs.map(d => `
      <tr class="${(!d.active && d.online) ? 'highlight' : ''}">
        <td>
          <div class="mono">${esc(d.mac)}</div>
          ${d.hostname ? `<div style="font-size:12px;color:var(--text-soft);">${esc(d.hostname)}</div>` : ''}
        </td>
        <td class="mono">${esc(d.ip)}</td>
        <td>${statusCell(d)}</td>
        <td style="color:var(--text-soft);">${esc(d.last_seen_at)}</td>
        <td class="mono" style="color:var(--text-soft);">${esc(d.bytes_human || '')}</td>
        <td>${d.known ? esc(d.expires_at) : '<span style="color:var(--text-muted);">—</span>'}</td>
        <td class="row-actions">
          <form method="post" action="/admin/macs/extend">
            <input type="hidden" name="_csrf" value="${safeTok}">
            <input type="hidden" name="mac" value="${esc(d.mac)}">
            <select name="days" title="授权时长">
              <option value="30">30 天</option>
              <option value="365" selected>1 年</option>
              <option value="1825">5 年</option>
              <option value="3650">10 年</option>
            </select>
            <button class="btn primary tiny" type="submit">${d.active ? '续期' : '授权'}</button>
          </form>
          ${d.known ? `
          <form method="post" action="/admin/macs/delete" onsubmit="return confirm('收回 ${esc(d.mac)} 的授权?')">
            <input type="hidden" name="_csrf" value="${safeTok}">
            <input type="hidden" name="mac" value="${esc(d.mac)}">
            <button class="btn danger tiny" type="submit">收回</button>
          </form>` : ''}
        </td>
      </tr>
    `).join('');
  }

  let lastData = null;
  let lastCsrf = null;

  const es = new EventSource('/admin/devices/stream');
  es.addEventListener('devices', (ev) => {
    const tok = csrfTok();
    if (ev.data === lastData && tok === lastCsrf) return;
    try {
      render(JSON.parse(ev.data), tok);
      lastData = ev.data;
      lastCsrf = tok;
    } catch (e) {
      console.warn('devices stream parse', e);
    }
  });
  es.onerror = () => {
    console.warn('devices stream error; reconnecting…');
  };
  window.addEventListener('pagehide', () => es.close());
})();
