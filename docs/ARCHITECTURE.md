# Click Architecture

## Compilation Pipeline (`click build`)

1. **Config & path validation** (`src/config.cl`): Parses `click.toml`, rejects unknown keys, unsafe `out_dir` paths, and CSP header injection characters.
2. **Symlink-safe discovery** (`src/builder.cl`): Walks `src/` and `public/` using `symlink_metadata`, failing immediately on any symlink. Detects route collisions before compilation.
3. **Parallel `.click` compilation** (`src/template.cl`): Compiles pages across CPU cores. Resolves frontmatter, JSON data, layouts, `<slot />`, `<Component />`, `{#each}`, `{#if}`, and the built-in components (`src/primitives.cl`, see [PRIMITIVES.md](PRIMITIVES.md)). Interpolated values are HTML-escaped and sealed so untrusted data can never execute in subsequent template passes.
   Children render before their parent, so `<ClickTab>` and `<ClickItem>` leave a marker that the parent replaces. After the layout, `primitives::finish` fills in tables of contents and filter counts, before the CSS purge reads the page. A marker that is left over is an error.
4. **O(N) CSS & HTML minification** (`src/minify.cl`): Deduplicates and hoists `<style>` blocks in cascade order (global -> layout -> page/component), inlines critical CSS into `<head>` for single-roundtrip first paint, and minifies HTML while preserving raw-text and inline phrasing whitespace.
   Modules of the `[wasm]` table are compiled before the pages (`src/wasm.cl`), so `<ClickWasm>` calls are checked against their exports.
5. **Parallel multi-codec precompression** (`src/compress.cl`): Generates `.br` (Brotli-11), `.zst` (Zstd-19), and `.gz` (Gzip-9) sidecars cached by content SHA-256 in `.click-cache/`.
6. **Atomic audit & publish** (`src/security.cl`, `src/builder.cl`): Tokenizes and audits every compiled HTML page and public `.html`/`.svg` asset. Builds into a staging directory and swaps into `dist/` only after all security and WCAG checks pass. Emits `sitemap.xml`, `robots.txt`, and Cloudflare Pages/Workers `_headers`.

### External stylesheet gate

With `inline_css = false`, WebKit runs `async`, `defer` and module scripts without waiting for the stylesheet. When one of them reads layout (`offsetWidth`, `getBoundingClientRect()`), WebKit styles the page with browser defaults, and when the stylesheet arrives every CSS transition runs from those colors. `blocking="render"` on the link does not prevent it. Neither does link order when the script is `async`, `defer` or a module. Without a layout read nothing flashes.

Click writes a small `<style>` before the link that sets `display: none` on the body, and the first rule of the stylesheet undoes it. Elements in a hidden body have no earlier style, so no transition starts. Both rules are in the cascade layer `click-gate` and the second uses `revert-layer`, so any `display` that your stylesheet sets on the body applies.

- Until the stylesheet arrives, layout reads return 0. Measure on `load` or with a `ResizeObserver`.
- If the stylesheet fails, an animation shows the page after three seconds. A stylesheet slower than that can flash as before.
- A CSP without `'unsafe-inline'` for styles blocks the gate, and the page loads as it did without it.
- Transitions on the `<html>` element itself are not covered, nor are pages whose own inline styles set `display` on the body.

### Release guards (`src/guards.cl`)

Every build and check inspects the staged output and Worker source. `--strict` turns these warnings into failures.

| Rule | Reported when |
| :--- | :--- |
| `wasm-csp` | The output has `.wasm` files or `security.wasm_scripts` is set, and the effective CSP lacks `'wasm-unsafe-eval'` |
| `duplicate-id` | One page uses an `id` more than once, outside `<template>` and SVG `<defs>` |
| `undefined-value` | A page uses `{name}` and nothing defines it, so it renders as nothing. Write `{{name}}` for literal braces. Layouts and components may leave values out |
| `not-found-canonical` | A `404.html` page declares a canonical URL, `hreflang` alternates or `og:url` |
| `turnstile-ready` | A script calls `turnstile.ready(`, which fails when `api.js` loads with `async` or `defer` |
| `webkit-focusout-close` | A `focusout` or `onBlur` handler closes its menu when `relatedTarget` is `null`. Safari sends that on mousedown for a clicked button or link, so the menu is gone before the click. A close inside `setTimeout`, and handlers that only pause or hold something, are not reported |
| `worker-redirect-error` | `src/worker.*`, `src/worker/`, `src/edge/`, `worker/`, `functions/`, or `_worker.js` sets `redirect: "error"` |
| `forbid-ga` | `security.forbid_ga = true` and the output mentions Google Analytics or Tag Manager |
| `primitive-structure` | Error. A built-in component lacks its label, repeats an id, stands outside its parent, or names something that is not there |
| `js-budget` | A page loads more uncompressed JavaScript than `build.js_budget_bytes` (no limit by default) |
| `js-duplicate-lib` | Note. A client script contains `zod`, `tailwind-merge` or `framer-motion`, or two scripts contain the same library or 10 KiB of the same code |
| `js-replaceable` | Note. A client script seems to build an accordion, tabs, a mobile menu or accessibility options that Click has without JavaScript |
| `wasm-unused` | A module of the `[wasm]` table that no page or script loads |
| `perf-iw10` | A page's compressed HTML is larger than `build.iw10_budget_bytes` (14,600 by default) |
| `headers-shadow-immutable` | A wildcard `/_click/*` rule in `public/_headers` takes the one-year cache away from content-hashed files |
| `cf-worker-first` | A Cloudflare Workers config (`wrangler.json`, `wrangler.jsonc`, or `wrangler.toml`) sets `assets.run_worker_first = true`, matches wildcard static asset patterns (`/_click/*`, `/images/*`, `/*.css`, etc.), or uses `/*` without excluding built `/_click/*` assets |
| `asset-size` | An output file is 15 MiB or larger. Above 25 MiB (26,214,400 bytes), the most Cloudflare accepts per file, `--target cloudflare` fails even without `--strict`. From 10 MiB it is a note. On Workers, files excluded by `.assetsignore` do not count (see below). `--target aws` and `local` skip the check |

The budget is checked on every target. Without sidecars (`--target cloudflare`, `precompress = false`) Click measures in memory: built-in Gzip first, then `gzip` and Brotli from `PATH` for pages above the budget. Brotli is measured whenever Gzip is above the budget, so the result matches a build with sidecars. `click build` prints the size and codec, and the manifest has them for each page as `transfer_bytes` and `transfer_codec`. `br_bytes`, `zst_bytes` and `gz_bytes` are `null` for a sidecar that was not written. The manifest is `click-manifest.json` in the output folder. With `--target cloudflare` it is left out of the upload; read `.click-cache/last-manifest.json` in the project, which every build writes. A page that cannot be measured gets a `perf-iw10-skipped` note.

`js_bytes` and `wasm_bytes` in the manifest are the uncompressed scripts and modules of each page, found by following literal imports. They are `null` when a page loads a script from another site or by a computed address.

### Script policy

Without scripts there is no `script-src`. `persist` adds `'self'`, and a `[wasm]` table adds `'self' 'wasm-unsafe-eval'`. Neither turns on `security.wasm` or `allow_unsafe_scripts`: the build accepts only the exact files that Click wrote.

### Files left out of the upload

Cloudflare Workers reads `.assetsignore`; Cloudflare Pages does not. `asset-size` follows it only when `wrangler.json`, `wrangler.jsonc` or `wrangler.toml` in the project root has `assets` or `main` and no `pages_build_output_dir`. Patterns with `[...]`, `\` or `**` inside a name exclude nothing in this check, and a `!` line cancels the exclusions before it, so a file that may be uploaded is always reported. To exclude a file for certain, put its path on the last line.

### Payment policy

`click port` looks for possible payment hosts (`js.`, `buy.`, `donate.`, `checkout.`, `billing.`) before removing scripts. Review `payment_origins` and `warnings` in `click-port-report.json`. `click check` also reports `payment-policy` as an informational note, not a strict failure. These are hints, not an allowlist: verify the origins and the integration before changing `click.toml`.

- Plain links to hosted checkout need no policy change. For forms, add the destination origin to `[security]` `csp_extra_form_action` even if the form posts to a local endpoint that redirects to checkout.
- For embedded payments, `allow_payment = true` removes `payment=()` from Permissions-Policy and sets Cross-Origin-Opener-Policy to `same-origin-allow-popups` instead of `same-origin`. Delegate `allow="payment"` to the checkout iframe. Add only the required script and frame origins to `csp_extra_script` and `csp_extra_frame` respectively.

### Cache policy

Files under `/_click/` are immutable for a year only when the name ends in a content hash (`style.3f2a9c1d04be.css`: eight or more hex digits; digits that read as a date do not count, and letters alone count from twelve on). Other `/_click/` files get `public, max-age=300, stale-while-revalidate=86400`. `Cache-Control` rules in `public/_headers` override both, in Cloudflare `_headers`, the AWS manifest, and `click serve` (which reads the project's `public/_headers` at startup). `/*` is the base, narrower rules override it, and among those the last one wins. The merged `_headers` holds at most 100 rules; hashed files without room for a rule revalidate, and more than 100 site rules fail the build. The AWS manifest takes no other header from `public/_headers`.

### Share images

Click sends `Cross-Origin-Resource-Policy: same-origin` for everything except share images, which other sites have to load: `/og/`, `/images/og/`, `og*` images in the root, and local files named in a page's `og:image`. Cloudflare `_headers` gets a `cross-origin` rule for those in the output. A folder gets one rule if it holds only share images. Your own `Cross-Origin-Resource-Policy` rules in `public/_headers` win. Images generated after `click build` have no rule unless their folder already had share images.

## Pre-Baked Wire Server (`click serve`)

At startup, `src/server.cl` reads `dist/` into an immutable `Arc<RouteTable>` backed by Clack's OS-entropy SipHash-2-4 `HashMap`. For each route and encoding (`br`, `zstd`, `gzip`, `identity`), the complete HTTP/1.1 response (status line, content headers, `Vary`, content-hash weak ETag, strict security headers, and compressed payload) is concatenated into a single contiguous `Vec<u8>`. Each `GET` request executes with lock-free lookup and a single `write_all()` syscall over `TCP_NODELAY` keep-alive connections, bounded by a total header deadline, per-IP connection cap, and strict request framing checks.
