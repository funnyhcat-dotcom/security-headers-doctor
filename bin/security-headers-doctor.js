#!/usr/bin/env node
import { readHeaders, auditHeaders, formatReport } from '../src/index.js';

function help() {
  return `security-headers-doctor\n\nAudit HTTP security headers from a headers file, JSON, or curl output.\n\nUsage:\n  security-headers-doctor <headers.txt> [options]\n  headers-doctor <headers.txt> [options]\n\nOptions:\n  --format <text|json|markdown> Output format (default: text)\n  --fail-on <none|warn>         Exit non-zero for warnings (default: none)\n  -h, --help                    Show help\n\nExamples:\n  curl -I https://example.com | npx security-headers-doctor -\n  security-headers-doctor headers.txt --fail-on warn\n  security-headers-doctor headers.txt --format markdown > HEADERS_AUDIT.md\n`;
}
const args = process.argv.slice(2);
if (args.includes('-h') || args.includes('--help') || !args.length) { process.stdout.write(help()); process.exit(0); }
let file = null, format = 'text', failOn = 'none';
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === '--format') format = args[++i] || format;
  else if (a === '--fail-on') failOn = args[++i] || failOn;
  else if (!a.startsWith('-') && !file) file = a;
  else { console.error(`Unknown option: ${a}`); process.exit(2); }
}
if (!['text', 'json', 'markdown'].includes(format)) { console.error('Invalid --format'); process.exit(2); }
if (!['none', 'warn'].includes(failOn)) { console.error('Invalid --fail-on'); process.exit(2); }
try {
  const text = file === '-' ? await new Promise(resolve => { let d=''; process.stdin.on('data', c => d += c); process.stdin.on('end', () => resolve(d)); }) : readHeaders(file);
  const report = auditHeaders(text);
  process.stdout.write(formatReport(report, format));
  if (failOn === 'warn' && report.summary.warnings) process.exit(1);
} catch (err) {
  console.error(`security-headers-doctor: ${err.message}`);
  process.exit(1);
}
