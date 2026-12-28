# Security Policy

Click treats security as a compile-time invariant, not a runtime middleware layer.

## Security Comparison: Click vs Next.js and Astro

| Attack Class | Next.js (Node/React) | Astro (Node/Islands) | Click v0.6.0 (Clack, Zero-JS) |
| --- | --- | --- | --- |
| Browser XSS execution | Hydration requires `script-src` | Islands require `script-src` | **`default-src 'none'`, zero `script-src` by default** |
| Template / JSON data injection | `dangerouslySetInnerHTML`, RSC/props | `set:html`, MDX, island props | **Context-aware escaping + sealed markers (strips `U+0001`/`U+0002`)** |
| Dangerous HTML / SVG / XHTML | Runtime/app responsibility | Runtime/app responsibility | **Build fails on `<base>`, `<object>`, `<embed>`, `<iframe srcdoc>`, SVG `<foreignObject>`/`<animate>`/`<set>`, `.xhtml` DTD `ATTLIST`, `<meta set-cookie>`, Trojan-Source bidi/NUL** |
| JSON-LD injection | Raw string interpolation risks | Raw string interpolation risks | **Validated via `serde_json` + `</script>`/`<!--` escaped** |
| Middleware / SSR bypass | Middleware header/routing CVEs | SSR adapter & `/_image` SSRF | **Zero runtime SSR / zero image-proxy SSRF surface** |
| HTTP Request Smuggling | Relies on Node HTTP parser | Relies on Node HTTP parser | **Strict RFC 9112 byte parser: rejects TE+CL, invalid tokens/Host, bare CR/LF, obs-fold, returns 431** |
| Path traversal & Windows devices | OS/adapter dependent | OS/adapter dependent | **Blocks `..`, `%252e`, `\`, UNC, drive letters, `CON`/`NUL`/`PRN`, symlinks** |
| Outbound SSRF (`click port`) | N/A (runtime fetch/image proxy) | `/_image` endpoint SSRF | **Blocks IMDS `169.254.169.254`, IPv4-mapped IPv6, octal/hex/decimal IPs, CGNAT, multicast, cross-origin redirects** |
| Supply-chain surface | 200–600+ npm packages | 150–300+ npm packages | **Zero runtime npm dependencies; single 1.53 MiB memory-safe Clack binary** |
| Turnstile / form protection | Custom CSP often adds `unsafe-inline` | Custom CSP often adds `unsafe-inline` | **`security.turnstile = true` adds ONLY `https://challenges.cloudflare.com` (zero `unsafe-inline`/`unsafe-eval`)** |

## Built-in Security Guarantees

- **Zero-JS CSP by default**: `default-src 'none'` with no `script-src` directive — browser script execution is structurally blocked.
- **Compile-time XSS elimination**: Every `{expr}` interpolation is context-escaped and sealed; `<script>` tags (other than `serde_json`-validated `application/ld+json`), inline `on*=` handlers, `<base>`, `<object>`, `<embed>`, `<iframe srcdoc>`, SMIL/SVG script vectors, and unsafe URL schemes fail the build before output is published.
- **Memory-safe native toolchain**: Written in Clack (`#![forbid(unsafe_code)]`, Trojan-Source bidi Unicode rejected, OS-entropy SipHash-2-4 hash maps).
- **Hardened RFC 9112 HTTP/1.1 server**: Strict path canonicalization and Windows/POSIX device-name rejection, 8 KiB header cap (`431`), total header deadline, proxy-aware connection limits with `503 Retry-After` and RAII drop guards, strict framing checks before method dispatch, `GET`/`HEAD`-only method allowlist, and fail-closed `Origin` + `Sec-Fetch-Site` CSRF helper.

## Reporting a Vulnerability

Please open a private security advisory on GitHub (`https://github.com/michael-berardi/click/security/advisories/new`). Do not publish exploit details in public issues before a fix is released.
