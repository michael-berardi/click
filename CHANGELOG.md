# Changelog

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
