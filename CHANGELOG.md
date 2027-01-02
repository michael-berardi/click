# Changelog

## 0.9.5 (2027-01-02)

- Rebuilt on Clack 0.12.0 (explicit `&outer[..]` slice coercion in `src/update.cl` for stack-allocated `[u8; 96]` arrays). Updated the source-build Clack version note in README.md.

## 0.9.4 (2027-01-02)

- Rebuilt on Clack 0.11.0. Updated the source-build Clack version note in README.md.

## 0.9.3 (2027-01-02)

- **Hybrid/SSR favicon guard refinement**: `guards::favicon_integrity` now resolves static favicon files in `public/` when `public_dir` points to a generated staging folder (e.g., `.click/assets`), and restricts homepage icon checks to `index.html`, `<locale>/index.html`, and `<locale>.html` rather than treating synthetic SSR shell files such as `shell.html` as homepages.

## 0.9.2 (2027-01-02)

- **Favicon integrity guard (`favicon-ico-missing`, `favicon-ico-invalid`, `favicon-link-missing`, `favicon-apple-touch-format`, `favicon-link-broken`)**: `click check` and `click build` now audit built sites for a valid binary `/favicon.ico` (`00 00 01 00` ICO magic bytes, catching missing files or PNG/SVG/HTML files renamed to `.ico`), presence of `<link rel="icon">` on homepages, PNG-only `apple-touch-icon` targets (rejecting unsupported WebP/SVG), and matching magic bytes for every local icon link.

## 0.9.1 (2027-01-01)

- **Cloudflare Workers efficiency guard (`cf-worker-first`)**: `click check` and `click build` now audit `wrangler.json`, `wrangler.jsonc`, and `wrangler.toml` `assets.run_worker_first` configs and warn when `run_worker_first = true`, static asset patterns, or unnegated `/*` routes force immutable/static assets (CSS, JS, images, fonts, WASM, `/_click/*`) through the Worker instead of Cloudflare Static Assets.
- **Stripped size-optimized WASM builds**: `click` now passes `--strip` explicitly alongside `--opt-size` when compiling `[wasm]` Clack modules, keeping edge/browser WASM bundles minimal.
- **Static `.wasm` media-directory caching**: Click's generated Cloudflare `_headers` now treats `.wasm` alongside media/font extensions in static media-only `public/` directories (with stale-while-revalidate caching), complementing immutable rules for hashed `/_click/*.wasm` bundles.

## 0.9.0 (2027-01-01)

### Security Hardening
- **HTML, SVG, MathML, XHTML, XSLT & Template audit hardening**: Closes foreign-content rawtext breakouts (`<svg>`/`<math>` `<style>`/`<title>`), `<noscript>` rawtext breakouts, `<frameset>` tricks, arbitrary XLink namespace prefixes (`x:href`), all XSLT stylesheets (`.xsl`/`.xslt`, `1999/XSL/Transform` namespaces, and non-CSS `<?xml-stylesheet?>` PIs, while keeping pure CSS `type="text/css"` styled XML feeds), ISO-2022-JP / non-whitespace C0 control characters, and template `{#if}` / `<{tag}>` context bypasses. Properly parses WHATWG `srcset` URLs (including commas in Cloudinary and `data:image/svg+xml` URLs).
- **HTTP server DoS & disclosure hardening**: Direct Unix `recv`/`send` I/O restores enforced 10 s read/header deadlines (eliminating silent-client Slowloris hangs), adds total per-response write deadlines, cuts descriptor usage from 3 FDs/connection to 1 FD/connection, enforces proxy-aware per-IP rate limits from `X-Forwarded-For` behind `--trusted-proxy`, caps `--max-conns` at 4,096, and blocks serving internal Cloudflare files (`_worker.js`, `_redirects`, `_routes.json`, `_headers`, `.assetsignore`).
- **Build, filesystem, cache & WASM confinement**: Enforces canonical project-root symlink confinement across sources, layouts, components, `head_file`, `data`, `.click-cache`, `out_dir`, and `click new`; audits `_headers`, `_redirects`, `.xht`, `.svgz`, `.xsl`, and `.xml`; uses `O_NOFOLLOW` writes and unpredictable temp names; scans WASM `.cl` dependencies (`include_str!`/`include_bytes!`/`mod`) for project confinement and includes dependency hashes in the WASM cache key; fixes `EPERM` PID misclassification in staging cleanup; hardens `forbid_ga` against JS `\uXXXX` and HTML-entity obfuscation.
- **SSRF & `click port` hardening**: Adds post-resolution DNS IP verification and IP pinning (`curl --resolve` + `--noproxy '*'`, Playwright `--host-resolver-rules` + off-origin route blocking), blocks NAT64/6to4/Teredo/ULA/mapped/compatible IPv6 and IDNA confusables, forbids remote sites from planting `_headers`/`_redirects`/`_routes.json`/`_worker.js`/`.assetsignore`, isolates browser temp directories (`0700`, no `/tmp/node_modules` walk-up), fixes `css_keep` frontmatter breakout and JSX/HTML sanitizer edge cases, and caps `port_reveal` CSS nesting depth.
- **Updater & CLI hardening**: Uses OS CSPRNG (`BCryptGenRandom` on Windows, `/dev/urandom` on Unix) for unpredictable non-symlink temp staging and per-install `0600` HMAC-SHA256 rollback keys; resolves symlinked Homebrew binaries; auto-tightens user-owned `0775` dirs to `0700`; refuses world-writable dirs and `temp_dir()` fallback; switches CLI parsing to strict fail-closed single-pass parsing (`--` sentinel, exits 2 on unknown flags, rejects `click bench` CRLF injection).
- **Parser DoS fixes**: Adds recursion depth cap in `focusout` (eliminating stack-overflow SIGSEGV on deeply nested parens), fixes O(n²) unterminated regex scans in `guards`, and replaces exponential recursive glob matchers with linear iterative matchers.

### Performance & Core Web Vitals
- **2.7× faster HTTP server (`125,618 req/sec` at 16 clients, `122 µs` p50 / `200 µs` p99)**: Direct Unix socket I/O with `TCP_NODELAY`, O(1) pre-resolved `not_found_dirs` lookup, and connection-local stream buffers.
- **1.2×–6.5× faster real-site builds**: Eliminates O(N²) `slice.chars().next()` scans across templates/guards/purger/porter, uses `Arc`-shared layouts/components and zero-copy template scope overlays, pre-parses shared CSS once with lock-free `ScriptRefs`, switches to deterministic work-stealing parallel page & asset pools, pipes `brotli -c`/`zstd -c` without temp-file churn, and adds 256-entry LUT CRC32 & DEFLATE tables.
- **Generated-site CWV & wire wins (zero visual/functional regression)**: Emits Cloudflare HTTP 103 Early Hints (`Link: <...>; rel=preload`) in `_headers`, extends immutable/SWR caching for content-hashed `public/` assets and fonts, hoists `<link rel="preload">` to top of `<head>` while preferring regular-400 Latin faces without stealing `fetchpriority="high"` from LCP images, omits `STYLE_GATE` on Zero-JS pages, keeps the first Markdown image eager (`decoding="async"`) and subsequent images lazy, expands safe HTML/CSS/JSON-LD minification and Zero-JS `@keyframes` / adjacent `@media` purging, and adds `.webmanifest`/`.txt`/`.ics`/`.csv`/`.wasm`/`.mjs` to precompressible assets.

## 0.8.3 (2027-01-01)

- Rebuilt on Clack 0.10.13 (fixing borrowed-view use-after-free in `splitn`/`rsplitn` and view-returning calls). Updated the source-build Clack version note in README.md.

## 0.8.2 (2026-12-29)

- Rebuilt on Clack 0.10.12. Updated the source-build Clack version note in README.md.

## 0.8.1 (2026-12-29)

- **New warning `webkit-focusout-close`**: a menu that closes on `focusout` or `onBlur` with `!el.contains(e.relatedTarget)` loses clicks in Safari. Safari does not focus a clicked button or link, so `relatedTarget` is `null`, the menu closes on mousedown, and the click hits nothing. Write `if (e.relatedTarget && !el.contains(e.relatedTarget)) close()` and close on outside clicks with a `pointerdown` listener on the document. Minified and compiled React scripts are checked too. `--strict` builds fail on it.
- Built pages are unchanged from 0.8.0. A site that passes the new check does not need a new deploy.

## 0.8.0 (2026-12-29)

- **Components without JavaScript**: tabs, accordion, dialog, menu, disclosure, filter, tip, theme switch, carousel, table of contents and form field. See `docs/PRIMITIVES.md`.
- **Accessibility options**: two text sizes (115% and 130%; the single one was 118%), every text can be translated, and `persist` keeps the choices across pages. Enter in a checkbox no longer reloads the page, and the statement link follows `base_path` and `trailing_slash`.
- **Scroll progress** can follow an article instead of the page.
- **WebAssembly from Clack**: a `[wasm]` table compiles Clack files during `click build`, and `<ClickWasm>` connects a function to form inputs.
- **No color flash with an external stylesheet**: with `inline_css = false`, a script that read layout while the stylesheet was loading made Safari fade links, buttons and panels in from the browser's default colors, even with the stylesheet ahead of the script. An inline style of 169 bytes now keeps the body out of layout until the stylesheet arrives. It needs no JavaScript, and transitions work as soon as the page shows. A script that measures the page before then reads 0 instead of unstyled sizes. If the stylesheet fails, the page shows after three seconds.
- **New checks**: `primitive-structure`, `js-budget` (with `build.js_budget_bytes`), `js-replaceable`, `js-duplicate-lib` and `wasm-unused`. `js-replaceable` and `js-duplicate-lib` are informational (`info`) and never fail `--strict`. `js-budget` has no limit until you set one.
- **Upgrade note**: `primitive-structure` is an error, with or without `--strict`. A page that renders `<ClickA11yDialog>` more than once, for example in both the layout and the page, now fails the build because the ids would clash. Keep one, usually in the layout.
- The manifest has `js_bytes` for pages with local scripts, where it was `null`, and a new `wasm_bytes`.
- Content hashes made only of digits, or of twelve or more letters, now get the one-year cache.
- The benchmarks against stock Astro 7.5.4 are re-measured with this release, as medians of three runs.
- The release binaries are built with Clack 0.10.11.

## 0.7.4 (2026-12-29)

- **Stylesheet before head scripts**: `click build` writes the page stylesheet ahead of the first script in the head. A script that read layout before the stylesheet arrived made Safari fade links and panels in from the browser's default colors on slow first visits. When other styles follow that script, the stylesheet stays at the end of the head, so the cascade never changes.
- **New warning `undefined-value`**: a page that uses `{name}` without defining it anywhere used to render nothing there, without a word. Write `{{name}}` for literal braces.
- **New warning `not-found-canonical`**: a 404 page that names another address, such as the home page, as its canonical address.
- The `payment-policy` hint no longer takes webhook event names for payment hosts.
- The release binaries are built with Clack 0.10.11.

## 0.7.3 — 2026-12-28

- **HTML budget on Cloudflare**: `perf-iw10` now also checks builds without sidecars (`--target cloudflare`, `precompress = false`), which used to pass unmeasured. `click build` prints the measured size and codec, and the manifest has them as `transfer_bytes` and `transfer_codec`. Brotli is measured whenever Gzip is above the budget, so the result matches a build with sidecars. `--strict` builds can fail on pages that were over the budget all along.
- **Manifest change**: `br_bytes`, `zst_bytes` and `gz_bytes` in `click-manifest.json` and `.click-cache/last-manifest.json` are now nullable. They are `null` when that sidecar was not written, always so with `--target cloudflare`; before, they held the uncompressed size. Scripts that read them as numbers must handle `null` or use `transfer_bytes`.
- **Shared stylesheets**: with `purge_css = false`, a stylesheet that several pages share is joined, minified and hashed once per build instead of once per page. The output is the same.
- **Share images**: Cloudflare `_headers` allows other sites to load images in `/og/` and `/images/og/`, `og*` images in the root, and local `og:image` files. They were blocked by `Cross-Origin-Resource-Policy: same-origin`. Your own rules win.
- **New warning `headers-shadow-immutable`**: a wildcard `/_click/*` rule in `public/_headers` replaces the one-year cache of content-hashed files.
- **New check `asset-size`**: a note from 10 MiB, a warning from 15 MiB, and an error above Cloudflare's 25 MiB per-file limit with `--target cloudflare`. Files excluded by `.assetsignore` do not count on Workers. Cloudflare Pages does not read that file, so there they do.
- Cache rules for sites with many hashed files are built without rescanning the file list for each one.
- The benchmarks against stock Astro are re-measured with this release and Astro 7.5.4, as medians of three runs.

## 0.7.2 (2026-12-28)

- The release binaries are built with Clack 0.10.10. When `click build` copies binary and media files from `public/` into a new `dist/`, they share disk blocks with the originals on APFS, and on Btrfs and XFS under Linux. On APFS these copies also keep the original modification time.
- An internal failure now ends with exit code 134 and its message, without a macOS crash report. Set `CLACK_BACKTRACE=1` to print a backtrace before the message on macOS and Linux.
- The macOS binaries are now built for macOS 14 or newer. Earlier ones were marked as needing macOS 27, which does not run on Intel Macs.
- The benchmarks against stock Astro are now medians of three runs. They replace the 0.7.1 figures, which came from a single run with much slower Astro results.

## 0.7.1 (2026-12-28)

- With `security.allow_payment = true`, Click sends `Cross-Origin-Opener-Policy: same-origin-allow-popups` so embedded checkout and wallet popups stay connected to their opener. The default remains `same-origin`.
- `click port` and `click check` flag possible payment integrations and suggest settings for scripts, frames, and form redirects without granting permissions. The `payment-policy` finding in `click check` is informational, even with `--strict`.
- Failed builds remove their `.staging` directory. New builds clear stale `.staging` and `.prev` directories left by interrupted builds without disturbing active builds.
- On APFS, Btrfs, and XFS, Clack builds with block-sharing `std::fs::copy` can share storage between binary and media assets in `public/` and `dist/`.

## 0.7.0 (2026-12-28)

### Animations survive the CSS purge and the port
- **CSS purge (`src/css_purge.cl`)**: `@keyframes` are never removed, used or not. Selectors are no longer dropped because of runtime state classes such as `.is-visible`, `.in-view`, `.visible`, `.active`, `.open`, and `.scrolled`. On sites that opt into scripts, classes and ids named in local `.js`, `.mjs`, `.wasm`, and inline scripts keep their rules. `@starting-style` inside `<style scoped>` is now scoped.
- **Scroll reveals (`src/port_reveal.cl`)**: Ported content that waited for a script (`opacity: 0` until `.is-visible`, `[data-visible]`, `:not(.in-view)`, AOS, inline start states, Tailwind `opacity-0 translate-y-4`) is shown without JavaScript, with a scroll-driven entrance where the browser supports it. Closed menus, dialogs, tooltips, and slides stay hidden, also when they share a class with a reveal. A state inside `@media` or `@container` counts only there, AOS start states included. Links get their pointer events back, also when the fade and `pointer-events: none` are in separate rules.
- **Hero stacking**: The entrance skips elements with layered children (matched by class, id, attribute, or element name), so hero text stays above its gradient. Captured canvas stages sit behind their siblings.
- **Porter fixes**: Rendered capture first scrolls through the page, up to 40 viewport heights; content further down is captured without that pass. `(scripting: none)` stays valid inside longer media queries. A ported mobile menu replaces the source drawer instead of duplicating its id, which had stopped the menu button from opening it. Without a rendered capture, the menu lists the links of both the desktop bar and the drawer, including links with nested labels, phone and mail links, and links to other sites.

### Cache headers
- **Only content-hashed `/_click/*` files are immutable**: `/_click/app.mjs` and `/_click/engine.wasm` now get `public, max-age=300, stale-while-revalidate=86400` in Cloudflare `_headers`, the AWS manifest, and `click serve`. They were cached for a year before, so updates did not reach returning visitors. The rules carry `base_path`. `Cache-Control` rules in your `public/_headers`, `/*` included, win over these defaults on all three. The merged file never has more than 100 rules, Cloudflare's limit: per-file rules make room for yours, and the build fails when yours alone exceed it. With `cf_headers = false`, repeated paths count too.

### `click check --strict`
- `click check` accepts `--strict` (exit 1 on warnings) and `--target`. A missing or unknown `--target` value exits with code 2, also as `--target=...`. New warnings, which also fail `click build --strict`:
  - `wasm-csp`: WebAssembly in the output, but the effective CSP has no `'wasm-unsafe-eval'` (with `--target aws`, the CSP of the AWS manifest).
  - `duplicate-id`: an `id` used twice in one page (`<template>` and SVG `<defs>` are ignored).
  - `turnstile-ready`: `turnstile.ready(`, which fails when the Turnstile script loads async.
  - `worker-redirect-error`: `redirect: "error"` in Worker code, which throws in Cloudflare `workerd`. TypeScript types do not count.
  - `forbid-ga`: Google Analytics or Tag Manager in the output, with `security.forbid_ga = true` (off by default).

## 0.6.0 (2026-12-28)

### Fleet Migration & Production Hardening
- **Opt-in first-party WebAssembly & strict CSP validation (`src/config.cl`, `src/security.cl`, `src/builder.cl`, `src/server.cl`)**: Added `security.wasm = true` and exact-path `security.wasm_scripts` allowlisting (defaults to `/_click/*` local module scripts, sets `script-src 'self' 'wasm-unsafe-eval'`, and adds `.wasm` compression/MIME), strict whole-token `security.csp_extra_script` validation (rejecting unsafe keywords, wildcards, paths, hashes, and nonces by name), additive `frame-src`/`connect-src`/`script-src` alongside `security.turnstile = true`, `security.allow_payment = true` (omits `payment=()` from `Permissions-Policy` so checkout iframes work), and path-and-header-name `public/_headers` merging with automatic `! Name` resets and `headers-override`/`headers-syntax` diagnostics.
- **Cloudflare Assets, nested 404, font preloads & sitemap parity (`src/builder.cl`, `src/config.cl`, `src/css_purge.cl`)**: Merges `public/.assetsignore` and appends `.click-owned` under `--target cloudflare`, renders nested `404.html` pages cleanly (e.g. `/es/404.html`), excludes `404` and `<meta name="robots" content="noindex">` routes (and their local `hreflang` alternates) from `sitemap.xml` with a `sitemap-override` warning when replacing `public/sitemap.xml`, prefers Latin `@font-face` subsets when auto-preloading, and supports an explicit `build.preload_fonts = ["/fonts/..."]` asset list.
- **Migration diagnostics & fail-closed porting (`src/port.cl`, `src/port_render.cl`)**: Reports server/API routes and dead or CSP-blocked external `<form>` actions with fail-closed symlink-safe server-code scanning (`--strict`), plus checked tab-panel visibility overrides (`opacity:1!important;visibility:visible!important;pointer-events:auto!important`) on `.click-tp-N` / `.click-fig-N` so CSS-only tabs reveal inactive panels.
- **Test Suite**: Expanded to 45 unit and security regression tests.

## 0.5.1 (2026-12-28)

### Changed
- Renamed the binaries to `click-macos-arm64` (macOS Apple Silicon) and `click-macos-x86_64` (macOS Apple Intel).

## 0.5.0 (2026-12-28)

### Cross-Platform & Universal Device Compatibility
- **Native 5-platform release binaries + Windows installer**: Ships SHA-256 verified standalone binaries for macOS (arm64, x86_64), Linux (arm64, x86_64), and Windows (x86_64 `.exe`), with `install.sh` (POSIX) and `install.ps1` (Windows PowerShell) plus Windows rename-aside self-update and `LOCALAPPDATA`/`APPDATA` paths.
- **Built-in pure-Clack RFC 1952 Gzip encoder (`src/compress.cl`)**: Deterministic, zero-dependency LZ77 + fixed-Huffman Gzip fallback guarantees precompression on stock Windows and minimal Linux containers without requiring external `gzip`/`brotli`/`zstd` binaries, alongside atomic temp-file sidecar publishing and a global CPU-bounded compressor limiter.
- **Universal browser & WCAG 2.1 AA progressive enhancement (`src/port.cl`, `src/template.cl`, `src/scaffold.cl`)**: `@supports not selector(:popover-open)` guard preventing stuck popovers on Safari <17 / Firefox <125 / Chrome <114, `@supports selector(:has(*))` tab/calculator fallbacks, explicit `.click-sr-only` rules, solid sticky header fallback outside scroll-timeline support, `-webkit-backdrop-filter` companions, `@media (forced-colors: active)` Windows High Contrast outlines, and 44px touch targets.

### Security & RFC 9112 Hardening
- **Strict RFC 9112 / 9110 HTTP/1.1 server (`src/server.cl`)**: Byte-level header/Host authority validation, checked decimal `Content-Length` smuggling rejection before method dispatch, unified origin-form and absolute-form request targets, RFC 9110 `Accept-Encoding` q-value negotiation, accurate `HEAD` + `304 Not Modified` (no spurious `Content-Length: 0`), `Date` header, `431 Request Header Fields Too Large`, HTTP `Range` (`206`/`416`) for iOS Safari media, streaming for assets >2 MiB, `/healthz`, proxy-safe `--max-conns` / `--max-conns-per-ip` / `--trusted-proxy` / `--behind-tls` with `503 Retry-After` and RAII connection guards.
- **Stronger-than-Next.js/Astro compile-time security (`src/security.cl`, `src/template.cl`, `src/port.cl`)**: Blocks `<base>`, `<object>`, `<embed>`, `<applet>`, `<iframe srcdoc>`, SVG `<foreignObject>`/`<animate>`/`<set>`, `<meta http-equiv="set-cookie">`, `.xhtml` DTD `ATTLIST`, NUL/Trojan-Source bidi controls, JSON-LD non-JSON payloads, reserved-marker `U+0001`/`U+0002` data smuggling, and Windows reserved device paths (`CON`/`NUL`/`PRN`/UNC/drive letters). Hardened SSRF guard blocks IPv4-mapped IPv6, octal/hex/decimal IPv4, CGNAT, and cloud IMDS (`169.254.169.254`). Added `security.turnstile = true` (strict origin-only `https://challenges.cloudflare.com`, zero `unsafe-inline`/`unsafe-eval`), `media-src 'self'`, and Cloudflare `! Cache-Control` overrides.

### Astro Parity & Cloud Deployment Efficiency
- **Full Astro authoring & porting parity (`src/template.cl`, `src/builder.cl`, `src/port.cl`)**: Native `.md` Markdown pages (XSS-safe, literal code blocks), depth-balanced nested components, named `<slot name="...">` + fallback slots, real `<style scoped>` (recursive `@media`/`@supports`/`@layer`, UTF-8 comment-safe), `<style media="print">` preservation, unlimited default page porting, automatic `site_url` extraction, per-page `lang`/`dir="rtl"`/head metadata, relative CSS `url()` rewriting, `<noscript>` unwrapping, and optional `/rss.xml` + `base_path` support.
- **Cloudflare & AWS deploy targets (`--target cloudflare|aws|local|all`)**: Cloudflare mode omits redundant `.br`/`.zst`/`.gz` sidecars and public manifests (4x fewer files under Pages' 20k limit); AWS mode emits `aws-deploy-manifest.json` with S3/CloudFront MIME, cache, and HSTS metadata; `public/_headers` merges instead of being overwritten; `--strict` fails before publication; `.click-owned` marker protects unrelated output directories.
- **Test Suite**: Expanded to 34 unit, adversarial security, RFC 9112, cross-OS, and pure-Clack Gzip round-trip tests.

## 0.4.0 (2026-12-28)

- **Zero-JS GPU Shader & Canvas Stage Adapter (`src/port_shader.cl`)**: Replaces the old static `y=0` 8fps ping-pong WebP capture with a generic, signal-driven multi-depth shader adapter. Probes fixed decorative WebGL/2D `<canvas>` backdrops across 7 scroll depths and temporal frames, then compiles scroll-reactive shaders into zero-JS `@property` + `animation-timeline: scroll(root)` 5-stop vertical depth/hue gradients, crisp scroll-keyed spatial residual overlays (preserving localized blooms, floor ridges, and resting shapes), dual-layer GPU-composited (`translate3d`) broad-ribbon caustics tinted dynamically from the captured accent hue, and signal-gated ambient particles/shadow sweeps — with full static `prefers-reduced-motion: reduce` fallback and zero inert `<canvas>` residue.
- **True Seamless Forward Crossfade Loops**: Non-scroll-reactive single-scene `<canvas>` stages now compile to 24-frame tail-to-head crossfaded forward loops (blended from 30 captured frames) (`build_forward_xfade_frames`) instead of reversing ping-pong loops.
- **Security & Correctness Hardening (`src/port_shader.cl`, `src/port_render.cl`, `src/port.cl`)**: Byte-safe UTF-8 stage matching (supports quoted, unquoted, and multi-class stage selectors while ignoring HTML comments), atomic canvas stripping + stage injection, fail-closed symlink-ancestor validation before writing shader assets, sandboxed Chromium probing (`chromiumSandbox: true`) targeting the exact detected stage class, and true `y=0` navbar snapshot/restoration preventing scrolled header classes from leaking into ported subpages.
- **Test Suite**: Expanded to 27 unit and adversarial security tests covering UTF-8 stage safety, symlink rejection, non-ocean canvas signal gating, forward crossfade blending, GPU `translate3d` caustics, and strict zero-JS CSS purge/minify/CSP verification.

## 0.3.0 (2026-12-27)

### Added
- **Rendered-DOM & interactive state capture in `click port`** (`--render`, auto-detected via `clackium`): captures post-hydration DOM, exact marquee repeat stride & velocity per breakpoint/locale, live tablist figures/captions/links/active-underline styles, inner-page mobile navigation drawers with active-row styling & localized current-page badges, scrolled header deltas, FAQ accordions, calculator preset states, and optional decorative `<canvas>` WebGL stage loops (`--capture-canvas`).
- **`trailing_slash = "never" | "always"`** in `click.toml` (auto-detected from canonical URLs) + automatic real `404.html` porting (strict HTTP 404 check, fail-closed WAF/challenge rejection) and guaranteed default `404.html` emission.
- **Full `<head>` metadata & sitemap parity**: preserves `og:*`, `twitter:*`, `hreflang`, `theme-color`, `viewport`, `manifest`, `robots.txt`, `llms.txt`, `og:image` localization, and sitemap `<lastmod>` + `<xhtml:link rel="alternate">`.
- **Native HTML zero-JS controls**: `<button popovertarget commandfor command="show-modal">` + `<dialog popover="auto">` with site-owned `html[data-a11y-*]` CSS rewriting, native `<details>/<summary>` accordions, CSS Scroll-Driven scrolled headers & reveals, `[forms]` config lowering with automatic cross-origin CSP `form-action` allowance, and `click-port-report.json` + `--strict` gate.

### Security & Fixes
- Fail-closed `waf-block-leak` build check preventing Cloudflare challenge/block pages or outbound IPs from ever being published.
- UTF-8 char-boundary safe slicing across accordion and marquee scanners (multi-byte CJK/Unicode safe).
- Quote-aware HTML attribute parser in form rewriting (`title="a>b"`, exact `action` vs `data-action`, `enctype="multipart/form-data"`, derived input `name`).
- Strict no-redirect size-capped script fetching (`--max-redirs 0 --max-filesize`) and deadlock-free subprocess wall-clock timeouts.
- Removed all remaining site-specific selectors/heuristics from generic framework code; expanded test suite to 26 unit and adversarial tests.

## 0.2.1 (2026-12-27)

- **Per-page content-addressed CSS chunks (`styles` frontmatter)**: `click port` writes deduplicated CSS chunks (`src/styles/c_<hash>.css` + `w_<hash>.css`) and declares each page's exact chunk list in frontmatter, eliminating cross-page font/style leaks and duplicate Tailwind `@layer base` bundles while speeding up multi-hundred-page builds.
- **Bounded 8-worker concurrency in `click build` and `click port`**: Prevents file-descriptor exhaustion (`EMFILE`) on 100+ page sites and accelerates full-site porting by ~5x.
- **Full-site `--sitemap` discovery & multilingual zero-JS lowering**: `click port --sitemap` parses same-origin `/sitemap.xml` and `/sitemap-index.xml`, preserves per-page `<html lang>`, localizes `.csv`/`.pdf` downloads, and matches multilingual marquee pause and mobile drawer triggers.
- **Pixel-exact zero-JS interactive widgets**:
  - Accessibility Options lowers all `data-a11y-open` triggers across a page, replaces dead JS `<dialog id="a11y-dialog">` cleanly without scroll-to-top hash jumps, supports `Normal`/`Large`/`Larger` text size, 4 animated switches, native `<button type="reset">`, WebKit `-webkit-backdrop-filter` blur, and avoids `filter` on `body` (which traps `position: fixed` modals).
  - Marquee pause places `<input>` before the track sibling inside `.click-mq-row` so CSS marquee animation runs and pauses cleanly with Pause/Play icon toggling.
  - Tablist lowering preserves 44px WCAG tap-target width & centering, places default-hidden rules before `:checked` rules, adds per-tab `<figcaption>` stacking, and toggles identity lens styles.
  - Scroll progress bar lowers to CSS Scroll-Driven Animations (`@supports (animation-timeline: scroll())`) and mobile nav drawers portal cleanly to the end of `<body>` with separate language switcher links.
  - Secondary eager images (`width > 96`) receive `fetchpriority="low"` so preloaded primary webfonts and LCP paint first.
  - HTML minifier preserves whitespace adjacent to `<br>` tags.

## 0.2.0 (2026-12-27)

- Add `click port` command to convert Astro and Next.js sites (live SSR snapshot, prebuilt `dist/`/`out/`, or direct `.astro`/`.tsx` source) into zero-JS Click projects with automatic asset localization, hydration stripping, and pure-CSS interactive lowering (radio tabs, marquee pause/play, mobile nav drawer, WCAG 2.1 AA accessibility dialog).
- Add sound, cascade-preserving per-page CSS tree-shaking (`src/css_purge.cl`) with Tailwind v3/v4 escaped selector support, `@layer`/`@media`/`@supports` preservation, last-wins `@keyframes` pruning, and automatic primary `.woff2` `fetchpriority="high"` font preloading.
- Harden CSS/HTML minifiers (`src/minify.cl`) for strict O(N) performance, Tailwind backslash/hex escapes, `--var: ;` custom properties, `0/**/auto`, and unquoted `url(...)`.
- Harden static security auditor (`src/security.cl`) against SVG SMIL `<animate>`/`<set>` `href`/event injection and `<meta http-equiv="refresh" content="...url=javascript:...">`, audit public `.xml`/`.xhtml`, escape `</style` in inlined CSS, enforce strict same-origin manual redirect checks + symlink rejection + TOML/frontmatter/template-interpolation sanitization in `click port`, and restrict immutable cache headers to content-hashed paths.

## 0.1.2 (2026-12-27)

- Add `update-contract: v1` marker to `docs/updates.md`.

## 0.1.1 (2026-12-27)

- Document update contract in `docs/updates.md` for full OSS release audit compliance.

## 0.1.0 (2026-12-27)

- Initial release of the Click web framework built in Clack.
- `.click` component, layout, slot, frontmatter, JSON data, `{#each}`, `{#if}`, and `<style>` compiler with O(N) HTML/CSS minification and critical CSS inlining.
- Built-in Zero-JS primitives (`<ClickScrollProgress />`, `<ClickA11yDialog />`, `<ClickJsonLd />`) and compile-time enforcement of 0 B client JavaScript.
- Multi-codec parallel precompression (Brotli-11, Zstd-19, Gzip-9) with SHA-256 build cache.
- Pre-baked in-RAM wire-buffer HTTP/1.1 server (`click serve` / `click dev`) with single-syscall responses, ETag/304, strict security headers, path-traversal blocking, and CSRF verification.
- Static security, WCAG 2.1 AA, SEO, and IW10 single-roundtrip budget auditor (`click check`).
- Built-in native HTTP latency & throughput benchmarker (`click bench`).
- Automatic Cloudflare Pages / Workers `_headers`, `sitemap.xml`, and `robots.txt` generation.
