import fs from 'node:fs';

export function parseHeaders(input) {
  const text = String(input || '').trim();
  if (!text) return {};
  try {
    const json = JSON.parse(text);
    return normalize(Object.fromEntries(Object.entries(json).map(([k, v]) => [k, Array.isArray(v) ? v.join(', ') : String(v)])));
  } catch {}
  const headers = {};
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || /^HTTP\//i.test(line)) continue;
    const idx = line.indexOf(':');
    if (idx === -1) continue;
    headers[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
  }
  return normalize(headers);
}
function normalize(headers) { return Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v])); }
function has(headers, name) { return headers[name.toLowerCase()]; }
function finding(level, code, message, fix) { return { level, code, message, fix }; }

export function auditHeaders(input, options = {}) {
  const headers = typeof input === 'string' ? parseHeaders(input) : normalize(input || {});
  const findings = [];
  const csp = has(headers, 'content-security-policy');
  if (!csp) findings.push(finding('warning', 'missing_csp', 'Content-Security-Policy is missing.', 'Add a CSP appropriate for your app.'));
  else {
    if (/unsafe-inline/.test(csp)) findings.push(finding('warning', 'csp_unsafe_inline', 'CSP contains unsafe-inline.', 'Prefer nonces/hashes instead of unsafe-inline.'));
    if (/default-src\s+[^;]*\*/.test(csp)) findings.push(finding('warning', 'csp_wildcard_default', 'CSP default-src allows wildcard.', 'Avoid wildcard default-src.'));
  }
  const hsts = has(headers, 'strict-transport-security');
  if (!hsts) findings.push(finding('warning', 'missing_hsts', 'Strict-Transport-Security is missing.', 'Add HSTS on HTTPS sites.'));
  else if (!/max-age=(\d+)/i.test(hsts) || Number(hsts.match(/max-age=(\d+)/i)?.[1] || 0) < 15552000) findings.push(finding('warning', 'weak_hsts', 'HSTS max-age is missing or short.', 'Use max-age of at least 15552000 seconds when ready.'));
  if (!has(headers, 'x-content-type-options')) findings.push(finding('warning', 'missing_x_content_type_options', 'X-Content-Type-Options is missing.', 'Add X-Content-Type-Options: nosniff.'));
  else if (has(headers, 'x-content-type-options').toLowerCase() !== 'nosniff') findings.push(finding('warning', 'bad_x_content_type_options', 'X-Content-Type-Options is not nosniff.', 'Set it to nosniff.'));
  if (!has(headers, 'referrer-policy')) findings.push(finding('warning', 'missing_referrer_policy', 'Referrer-Policy is missing.', 'Add strict-origin-when-cross-origin or no-referrer.'));
  if (!has(headers, 'permissions-policy')) findings.push(finding('info', 'missing_permissions_policy', 'Permissions-Policy is missing.', 'Restrict browser features your app does not use.'));
  const xfo = has(headers, 'x-frame-options');
  if (!xfo && !/frame-ancestors/i.test(csp || '')) findings.push(finding('warning', 'missing_frame_protection', 'No X-Frame-Options or CSP frame-ancestors found.', 'Add frame-ancestors in CSP or X-Frame-Options.'));
  if (has(headers, 'server')) findings.push(finding('info', 'server_header_present', 'Server header is present.', 'Consider removing or minimizing server version details.'));
  if (has(headers, 'x-powered-by')) findings.push(finding('info', 'x_powered_by_present', 'X-Powered-By header is present.', 'Remove framework fingerprinting headers.'));
  return { headers, findings, summary: { warnings: findings.filter(f => f.level === 'warning').length, info: findings.filter(f => f.level === 'info').length }, ok: findings.every(f => f.level !== 'warning') };
}

export function formatReport(report, format = 'text') {
  if (format === 'json') return `${JSON.stringify(report, null, 2)}\n`;
  if (format === 'markdown') {
    const lines = ['# Security Headers Doctor Report', '', `Summary: ${report.summary.warnings} warnings, ${report.summary.info} info`, ''];
    if (!report.findings.length) lines.push('✅ Security headers look healthy.');
    for (const f of report.findings) lines.push(`- **${f.level}** \`${f.code}\`: ${f.message} ${f.fix}`);
    return `${lines.join('\n')}\n`;
  }
  const lines = [`Security Headers Doctor: ${report.summary.warnings} warnings, ${report.summary.info} info`];
  if (!report.findings.length) lines.push('✓ Security headers look healthy.');
  for (const f of report.findings) lines.push(`${f.level === 'warning' ? '~' : 'i'} ${f.level} ${f.code} — ${f.message}\n  fix: ${f.fix}`);
  return `${lines.join('\n')}\n`;
}
export function readHeaders(file) { return fs.readFileSync(file, 'utf8'); }
