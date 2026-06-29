# security-headers-doctor

Audit HTTP security headers from a headers file, JSON, or `curl -I` output.

Use it before shipping a website or API to catch missing CSP, HSTS, frame protection, referrer policy, and fingerprinting headers.

## Quick start

```bash
curl -I https://example.com | npx security-headers-doctor -
```

```bash
npx security-headers-doctor headers.txt --fail-on warn
npx security-headers-doctor headers.txt --format markdown > HEADERS_AUDIT.md
```

## Checks

- Content-Security-Policy
- CSP `unsafe-inline` and wildcard `default-src`
- Strict-Transport-Security
- X-Content-Type-Options: nosniff
- Referrer-Policy
- Permissions-Policy
- X-Frame-Options / CSP frame-ancestors
- Server and X-Powered-By fingerprinting hints

## License

MIT
