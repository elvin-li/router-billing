# Lane web

Owned: `web/templates/**`, `web/static/**`.

Handlers live in `internal/server` and belong to other lanes. Do not rename, remove or add template data fields; if a template needs different data, append `REQUEST <lane>:` to the ledger.

Focus:
- Captive portal pages must work before the user has internet: no external CDN, font or analytics references anywhere in templates or static files.
- Page weight and speed on phones: inline vs. external assets, unminified or unused CSS/JS, images, number of requests.
- XSS: values placed into `<script>`, `on*` attributes, `href`/`src`, `style`; uses of `safeHTML`-style helpers or `template.HTML` on user-controlled data.
- JS correctness: errors in the browser console paths you can reason about, SSE/EventSource reconnect handling, double-submit protection on payment/redeem buttons, forms keep CSRF fields.
- Accessibility basics without redesign: labels for inputs, `lang`, viewport meta, contrast of error text.
- Verify by running the server package tests that render templates (through `slot`); templates are parsed by Go tests, so a broken template must fail a test.
