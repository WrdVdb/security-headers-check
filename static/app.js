'use strict';

// Everything coming from the scanned site (header values, URLs) is inserted
// with textContent / text nodes only — never innerHTML.

const form = document.getElementById('scan-form');
const input = document.getElementById('url');
const button = document.getElementById('scan-btn');
const statusEl = document.getElementById('status');
const result = document.getElementById('result');
const authUser = document.getElementById('auth-user');
const authPass = document.getElementById('auth-pass');
const insecure = document.getElementById('insecure');

const ICONS = { fail: '✗', warning: '!', pass: '✓', info: 'i' };
const LABELS = { fail: 'Failed', warning: 'Warnings', pass: 'Passed', info: 'Info' };

function el(tag, className, ...children) {
  const e = document.createElement(tag);
  if (className) e.className = className;
  for (const c of children) {
    if (c !== null && c !== undefined && c !== false) e.append(c);
  }
  return e;
}

// `user:pass@host` → `host`, so credentials never end up in the address bar.
function redactCredentials(url) {
  return url.replace(/^([a-z][a-z0-9+.-]*:\/\/)?[^/?#]*@/i, '$1');
}

async function scan(url) {
  const shown = redactCredentials(url);
  button.disabled = true;
  statusEl.textContent = `Scanning ${shown}…`;
  result.replaceChildren();
  history.replaceState(null, '', `?url=${encodeURIComponent(shown)}${insecure.checked ? '&insecure=1' : ''}`);
  try {
    // POST keeps the credentials out of URLs and server logs.
    const res = await fetch('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        url,
        username: authUser.value,
        password: authPass.value,
        insecure: insecure.checked,
      }),
    });
    const data = await res.json().catch(() => ({ error: res.statusText }));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    render(data);
    statusEl.textContent = '';
  } catch (err) {
    statusEl.textContent = '';
    result.replaceChildren(el('div', 'error', `Scan failed: ${err.message}`));
  } finally {
    button.disabled = false;
  }
}

function saveBlob(blob, fileName) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = fileName;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

function gradeClass(grade) {
  return 'grade grade-' + (grade === 'A+' ? 'aplus' : grade.toLowerCase());
}

function describeProbe(p) {
  if (!p) return null;
  switch (p.result) {
    case 'redirects_to_https': return `${p.url} → ${p.location} (${p.status})`;
    case 'serves_http': return `served over plain HTTP: ${p.final_url} (${p.status})`;
    default: return `not reachable (${p.error})`;
  }
}

function render(r) {
  const s = r.summary;
  const counts = el('div', 'counts',
    el('span', 'chip pass', `${s.passed} passed`),
    el('span', 'chip warning', `${s.warnings} warnings`),
    el('span', 'chip fail', `${s.failed} failed`),
    el('span', 'chip info', `${s.info} info`),
  );

  const meta = el('dl', 'meta');
  const addMeta = (k, v) => { if (v) meta.append(el('dt', null, k), el('dd', null, v)); };
  if (r.final_url !== r.url) addMeta('Final URL', r.final_url);
  addMeta('IP address', r.ip);
  addMeta('Status', String(r.status));
  if (r.basic_auth_user !== undefined) addMeta('Authentication', `Basic, user '${r.basic_auth_user}'`);
  for (const hop of r.redirects) addMeta('Redirect', `${hop.url} ─${hop.status}→ ${hop.location}`);
  addMeta('HTTP → HTTPS', describeProbe(r.http_probe));
  addMeta('Scanned', `${r.scanned_at} (${r.duration_ms} ms)`);

  const baseName = `security-headers-${new URL(r.final_url).hostname}`;

  const download = el('button', null, 'Download JSON');
  download.type = 'button';
  download.addEventListener('click', () => {
    saveBlob(new Blob([JSON.stringify(r, null, 2)], { type: 'application/json' }), `${baseName}.json`);
  });

  // The server renders this report as it is; nothing is scanned again.
  const pdf = el('button', null, 'Download PDF');
  pdf.type = 'button';
  pdf.addEventListener('click', async () => {
    pdf.disabled = true;
    pdf.textContent = 'Creating PDF…';
    try {
      const res = await fetch('/api/report.pdf', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(r),
      });
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        throw new Error(data.error || `HTTP ${res.status}`);
      }
      saveBlob(await res.blob(), `${baseName}.pdf`);
      statusEl.textContent = '';
    } catch (err) {
      statusEl.textContent = `Could not create the PDF: ${err.message}`;
    } finally {
      pdf.disabled = false;
      pdf.textContent = 'Download PDF';
    }
  });

  const summary = el('section', 'card',
    el('div', 'summary',
      el('div', gradeClass(r.grade), r.grade),
      el('div', 'summary-body',
        el('p', 'summary-url', r.url),
        el('p', 'score', `Score ${r.score}/100`),
        counts,
      ),
    ),
    meta,
    el('div', 'actions', download, pdf),
  );

  const sections = ['fail', 'warning', 'pass', 'info'].map((status) => {
    const items = r.findings.filter((f) => f.status === status);
    if (!items.length) return null;
    return el('section', 'card',
      el('h2', status, `${LABELS[status]} (${items.length})`),
      ...items.map(renderFinding),
    );
  });

  const rows = r.headers.map((h) => el('tr', null, el('td', null, h.name), el('td', null, h.value)));
  const raw = el('section', 'card',
    el('details', null, el('summary', null, `Raw headers (${r.headers.length})`), el('table', null, el('tbody', null, ...rows))),
  );

  result.replaceChildren(summary, ...sections.filter(Boolean), raw);
}

function renderFinding(f) {
  const body = el('div', null,
    el('div', 'f-title', f.title),
    el('div', 'f-header', f.header),
    f.detail ? el('div', 'f-detail', f.detail) : null,
    f.recommendation && f.status !== 'pass' ? el('div', 'f-fix', el('b', null, 'Fix: '), f.recommendation) : null,
  );
  return el('div', 'finding',
    el('div', `icon ${f.status}`, ICONS[f.status]),
    body,
    el('div', 'penalty', f.penalty ? `-${f.penalty}` : ''),
  );
}

form.addEventListener('submit', (e) => {
  e.preventDefault();
  const url = input.value.trim();
  if (url) scan(url);
});

const params = new URLSearchParams(location.search);
const initial = params.get('url');
insecure.checked = params.get('insecure') === '1';
if (initial) {
  input.value = initial;
  scan(initial);
} else {
  input.focus();
}
