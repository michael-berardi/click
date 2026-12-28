# Changelog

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
