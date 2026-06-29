import test from 'node:test';
import assert from 'node:assert/strict';
import { parseHeaders, auditHeaders, formatReport } from '../src/index.js';

test('parses header text and json', () => {
  assert.equal(parseHeaders('HTTP/2 200\nX-Test: yes')['x-test'], 'yes');
  assert.equal(parseHeaders('{"X-Test":"yes"}')['x-test'], 'yes');
});

test('good headers have no warnings', () => {
  const report = auditHeaders("Content-Security-Policy: default-src 'self'; frame-ancestors 'none'\nStrict-Transport-Security: max-age=31536000\nX-Content-Type-Options: nosniff\nReferrer-Policy: strict-origin-when-cross-origin\nPermissions-Policy: camera=()");
  assert.equal(report.summary.warnings, 0);
});

test('bad headers report common issues', () => {
  const report = auditHeaders("Content-Security-Policy: default-src * 'unsafe-inline'\nX-Powered-By: Express");
  assert.ok(report.findings.some(f => f.code === 'csp_unsafe_inline'));
  assert.ok(report.findings.some(f => f.code === 'missing_hsts'));
  assert.ok(report.findings.some(f => f.code === 'missing_x_content_type_options'));
  assert.ok(report.findings.some(f => f.code === 'x_powered_by_present'));
});

test('formats text json markdown', () => {
  const report = auditHeaders('');
  assert.match(formatReport(report, 'text'), /Security Headers Doctor/);
  assert.match(formatReport(report, 'markdown'), /Doctor Report/);
  assert.doesNotThrow(() => JSON.parse(formatReport(report, 'json')));
});
