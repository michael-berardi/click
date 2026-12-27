# Security Policy

Click treats security as a compile-time invariant, not an afterthought.

## Built-in Security Guarantees

- **Zero-JS CSP by default**: `default-src 'none'` with no `script-src` directive — browser script execution is blocked even if untrusted HTML were ever introduced.
- **Compile-time XSS elimination**: Every `{expr}` interpolation is context-escaped; `<script>` tags (other than safely escaped `application/ld+json`), inline `on*=` handlers, and `javascript:` / `vbscript:` / `data:text/html` URLs fail the build.
- **Memory-safe native toolchain**: Written in Clack (`#![forbid(unsafe_code)]`, Trojan-Source bidi Unicode rejected, OS-entropy SipHash-2-4 hash maps immune to HashDoS).
- **Hardened HTTP server**: Strict path canonicalization and traversal rejection (`..`, `%2e`, null bytes, backslashes), 8 KiB header cap, total header deadline, per-IP connection cap, strict HTTP framing (rejecting smuggling/desync), `GET`/`HEAD`-only method allowlist (`405` on `POST` and all other methods), and fail-closed `Origin` + `Sec-Fetch-Site` CSRF helper.

## Reporting a Vulnerability

Please open a private security advisory on GitHub (`https://github.com/michael-berardi/click/security/advisories/new`). Do not publish exploit details in public issues before a fix is released.
