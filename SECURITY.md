# Security Policy

Click treats security as a compile-time invariant, not a runtime middleware layer.

## Security Comparison: Click vs Next.js and Astro

| Attack Class | Next.js (Node/React) | Astro (Node/Islands) | Click v0.9.0 (Clack, Zero-JS) |
| --- | --- | --- | --- |
| Browser XSS execution | Hydration requires `script-src` | Islands require `script-src` | **`default-src 'none'`, zero `script-src` by default** |
| Template / JSON data injection | `dangerouslySetInnerHTML`, RSC/props | `set:html`, MDX, island props | **Context-aware escaping + sealed markers (strips `U+0001`–`U+0005`), blocks `{#if}` in style/unquoted attrs and `<{tag}>`** |
| Dangerous HTML / SVG / XHTML / XSLT | Runtime/app responsibility | Runtime/app responsibility | **Build fails on `<base>`, `<object>`, `<embed>`, `<iframe srcdoc>`, `<frameset>`, SVG/MathML foreign-content breakouts, `<noscript>` breakouts, XLink prefix tricks, all XSLT stylesheets (`.xsl`/`.xslt`, `1999/XSL/Transform` namespaces, and non-CSS `<?xml-stylesheet?>` PIs; pure CSS `type="text/css"` styled feeds remain allowed), `.xhtml` DTD `ATTLIST`, `<meta set-cookie>`, ISO-2022-JP / non-whitespace C0 control chars, Trojan-Source bidi/NUL** |
| JSON-LD injection | Raw string interpolation risks | Raw string interpolation risks | **Validated via `serde_json` + `</script>`/`<!--` escaped** |
| Middleware / SSR bypass | Middleware header/routing CVEs | SSR adapter & `/_image` SSRF | **Zero runtime SSR / zero image-proxy SSRF surface; `click serve` blocks internal `_worker.js`, `_redirects`, `_routes.json`, `_headers`, `.assetsignore`** |
| HTTP Request Smuggling & Slowloris | Relies on Node HTTP parser | Relies on Node HTTP parser | **Strict RFC 9112 byte parser (rejects TE+CL, invalid tokens/Host, bare CR/LF, obs-fold, returns 431), real 10 s header/read & total-write deadlines, 1 FD per connection, proxy-aware `X-Forwarded-For` per-IP limits** |
| Path traversal & symlink escapes | OS/adapter dependent | OS/adapter dependent | **Blocks `..`, `%252e`, `\`, UNC, drive letters, `CON`/`NUL`/`PRN`, intermediate symlinks (build, port, scaffold, `.click-cache`, WASM `include_str!`), Unix `O_NOFOLLOW` writes** |
| Outbound SSRF (`click port`) | N/A (runtime fetch/image proxy) | `/_image` endpoint SSRF | **Post-resolution DNS verification + IP pinning (`curl --resolve` + `--noproxy '*'`, Playwright `--host-resolver-rules` + off-origin route blocking); blocks IMDS `169.254.169.254`, IPv4-mapped/compatible/NAT64/6to4/Teredo/ULA IPv6, octal/hex/decimal IPs, CGNAT, multicast, IDNA confusables, non-80/443 ports** |
| Supply-chain & updater surface | 200–600+ npm packages | 150–300+ npm packages | **Zero runtime npm dependencies; single native Clack binary; SHA-256 release verification over TLS 1.2+, unpredictable non-symlink temp staging, `0700` private dir checks, and per-install HMAC-SHA256 rollback verification** |
| Turnstile / form protection | Custom CSP often adds `unsafe-inline` | Custom CSP often adds `unsafe-inline` | **`security.turnstile = true` adds ONLY `https://challenges.cloudflare.com` (zero `unsafe-inline`/`unsafe-eval`)** |

## Built-in Security Guarantees

- **Zero-JS CSP by default**: `default-src 'none'` with no `script-src` directive — browser script execution is structurally blocked.
- **Compile-time XSS elimination**: Every `{expr}` interpolation is context-escaped and sealed; `<script>` tags (other than `serde_json`-validated `application/ld+json`), inline `on*=` handlers, `<base>`, `<object>`, `<embed>`, `<iframe srcdoc>`, `<frameset>`, SVG/MathML foreign-content and `<noscript>` breakouts, XLink-prefixed URLs, XSLT vectors, SMIL script vectors, non-whitespace C0 control characters, and unsafe URL schemes fail the build before output is published.
- **Memory-safe native toolchain**: Written in Clack (Trojan-Source bidi Unicode rejected, OS-entropy SipHash-2-4 hash maps, bounded narrow POSIX/Windows FFI only for Unix `recv`/`send`/`O_NOFOLLOW`/`chmod`/`geteuid` and Windows `BCryptGenRandom`).
- **Hardened RFC 9112 HTTP/1.1 server**: Strict path canonicalization and Windows/POSIX device-name rejection, blocks Cloudflare internal control files (`_worker.js`, `_redirects`, `_routes.json`, `_headers`, `.assetsignore`), 8 KiB header cap (`431`), enforced 10 s header/read and total-write deadlines, proxy-aware `X-Forwarded-For` per-IP and global connection limits with `503 Retry-After` and RAII drop guards, strict framing checks before method dispatch, `GET`/`HEAD`-only method allowlist, and fail-closed `Origin` + `Sec-Fetch-Site` CSRF helper.
- **DoS-resistant compiler & guards**: Iterative O(N·M) wildcard/glob matchers, bounded recursion in JS/CSS parsers, linear-time regex-literal scanning, and O(1) UTF-8 scanning across templates, minifiers, purgers, and guards.

## Reporting a Vulnerability

Please open a private security advisory on GitHub (`https://github.com/michael-berardi/click/security/advisories/new`). Do not publish exploit details in public issues before a fix is released.
