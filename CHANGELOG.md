# Changelog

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
