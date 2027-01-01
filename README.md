# Click

Click is a zero-JavaScript web framework. On an Apple M5 Max, Click rebuilt five pages in **28 ms** and served **125,618 req/sec** over HTTP/1.1 keep-alive. Stock Astro v7.5.8 took **491 ms** and served **9,515 req/sec**.

What still works with JavaScript off? On a production agency site we ported from Astro, visitors could switch tabs, open the mobile menu and change accessibility settings. Mobile Lighthouse measured **0 B of JavaScript** and **2.3 s** to paint the largest element, down from 496.5 KiB and 7.9 s.

[Try it on a copy of your site](#quick-start). Click writes the port to a new directory. Keep your current build and deployment in place while you compare them.

## Click v0.9.0 vs stock Astro v7.5.8

Both frameworks built the same five pages with the same layout, stylesheet and card grid. We ran the benchmark three times on one 18-core Apple M5 Max running macOS and report medians. Each run alternated five cold and five warm builds. For serving, we compared `click serve` with `astro preview` over local HTTP/1.1 keep-alive: 5,000 requests with 16 clients and 1,000 with one.

| Metric | Click v0.9.0 | Stock Astro v7.5.8 | Difference |
| --- | ---: | ---: | ---: |
| Warm rebuild (median) | **28 ms** | 491 ms | 17.5× faster |
| Cold build (median) | **37 ms** | 537 ms | 14.5× faster |
| Throughput (16 clients) | **125,618 req/sec** | 9,515 req/sec | 13.2× higher |
| p99 latency (16 clients) | **200 µs** | 3,674 µs | 18.4× lower |
| Server memory (RSS) | **5.9 MiB** | 242.1 MiB | 40.9× less RAM |
| Install footprint | **2.44 MiB** | 176 MiB | 72× smaller |
| Throughput (1 client) | **51,687 req/sec** | 5,897 req/sec | 8.8× higher |
| p50 latency (1 client) | **17 µs** | 146 µs | 8.6× lower |
| p99 latency (1 client) | **45 µs** | 402 µs | 8.9× lower |

Other work was running on the machine during all three runs. RSS measures the serving process after requests. Install size compares the stripped Click binary with Astro’s `node_modules` directory. Ratios use unrounded measurements. [Inspect the raw runs](docs/BENCHMARKS.md) or run [the benchmark](bench/astro-vs-click.sh) from this repository:

```sh
bash bench/astro-vs-click.sh
```

## What changed in the browser

This separate Lighthouse audit compares the live agency site with its Click port. Astro also supports pages with no JavaScript. The scripts below came from this particular site.

| Lighthouse | Click port | Live Astro site |
| --- | ---: | ---: |
| Mobile Largest Contentful Paint | **2.3 s** | 7.9 s |
| Mobile Total Blocking Time | **0 ms** | 5,840 ms |
| Mobile Speed Index | **0.9 s** | 5.0 s |
| Mobile JavaScript | **0 B** | 496.5 KiB (38 scripts) |
| Mobile page weight | **428.5 KiB** | 857.7 KiB |
| Mobile performance | **99/100** | 42/100 |
| Desktop Largest Contentful Paint | **0.5 s** | 1.0 s |
| Desktop JavaScript | **0 B** | 538.4 KiB (45 scripts) |
| Desktop performance | **100/100** | 85/100 |

Both sites scored 100 in accessibility, best practices and SEO on mobile and desktop.

## Interactive components, no JavaScript

Tabs, accordions, dialogs, menus, filters, carousels and tables of contents are built in. They compile to HTML and CSS, support the keyboard and reduced motion, and send **0 B of JavaScript** by default:

```html
<ClickTabs label="Plans">
  <ClickTab label="Monthly">...</ClickTab>
  <ClickTab label="Yearly" open>...</ClickTab>
</ClickTabs>
```

Need live calculation? Add a Clack file to the `[wasm]` table. `click build` compiles it to WebAssembly and checks every call against its exports. `<ClickWasm>` connects it to form inputs with small scripts that Click writes. [See every component](docs/PRIMITIVES.md) or [build a WebAssembly calculator](docs/PRIMITIVES.md#webassembly-from-clack).

## Which sites fit

Click compiles marketing sites, docs and portfolios to static HTML and CSS. Write single-file pages or Markdown with layouts, named slots, frontmatter, JSON data and scoped CSS. File paths define routes. The compiler removes unused CSS per page and precompresses the output. One native binary builds and serves the site without Node.js or npm.

For existing Astro or Next.js projects, `click port` copies assets, keeps metadata and converts recognized tabs, menus and dialogs to HTML and CSS. For decorative canvases, `--capture-canvas` turns rendered frames into scroll effects or loops with a reduced-motion fallback. Keep live WebGL, client-side application state and per-request rendering in your existing framework.

## Security defaults

Next.js hydration and Astro islands need permission to execute scripts. Click rejects executable scripts and inline event handlers at build time. Its default Content Security Policy sets `default-src 'none'` without a script allowance. Opting into Turnstile allows the Cloudflare challenge origin without enabling inline scripts or eval.

Click escapes template values by context and validates JSON-LD. The native HTTP/1.1 server accepts GET and HEAD, rejects ambiguous request framing under RFC 9112 and caps headers at 8 KiB. [Compare the controls with Next.js and Astro](SECURITY.md).

## Install

Install the SHA-256 verified release binary on **macOS** (Apple Silicon arm64 or Apple Intel x86_64) or **Linux** (arm64 or x86_64):

```sh
curl -fsSL https://raw.githubusercontent.com/michael-berardi/click/main/install.sh | sh
click --version
```

Install on **Windows** (PowerShell, x86_64):

```powershell
irm https://raw.githubusercontent.com/michael-berardi/click/main/install.ps1 | iex
click --version
```

Or build from source with [Clack](https://github.com/michael-berardi/clack) 0.10.13 or newer:

```sh
git clone https://github.com/michael-berardi/click.git
cd click
clack build --release --strip .
install -m 0755 .clack-out/click "$HOME/.local/bin/click"
```

## Quick start

From the parent directory of an Astro or Next.js project named **my-site**, create a separate preview:

```sh
click port ./my-site ./click-preview
click build --strict click-preview
click check click-preview
click serve click-preview --port 4321
```

Open <http://127.0.0.1:4321/>. Disable JavaScript, reload and test the menu and keyboard navigation against the original. Check the audit for zero bytes of JavaScript. To discard the preview, stop the server with Ctrl+C and delete only the new **click-preview** directory.

Starting from a URL? Replace the first command with `click port https://your-site.example ./click-preview --sitemap`. For a new site, use `click new click-preview` instead. Run `click dev click-preview` for live rebuilds. [See the page syntax and porting guide](docs/ARCHITECTURE.md).

## Build and deploy

The five native binaries cover macOS (Apple Silicon arm64, Apple Intel x86_64), Linux (arm64, x86_64), and Windows (x86_64). The built-in pure-Clack Gzip encoder needs no external tools. A strict three-page build took 7 ms on Linux arm64 and 23 ms on Windows x86_64.

- **Cloudflare Pages:** `click build --strict --target cloudflare click-preview` writes cache headers and skips redundant compressed files.
- **AWS:** `click build --strict --target aws click-preview` emits a deployment manifest for S3 and CloudFront.
- **Self-hosted:** The quick start serves precompressed responses from memory, streams files over 2 MiB from disk and exposes a health check at `/healthz`.

## Privacy

Click collects no telemetry. Builds, checks and serving run locally. The benchmark sends requests to the URL you specify.
Porting fetches the supplied site. Rendering can load third-party assets. Use `--no-render` to fetch only from the supplied origin.
Interactive sessions outside CI check GitHub Releases at most once a day without cookies, identifiers or host data.
Set `CLICK_NO_UPDATE_CHECK=1` or `DO_NOT_TRACK=1` to turn off update checks. See [PRIVACY.md](PRIVACY.md) for storage and network details.

## License

Apache-2.0. See [LICENSE](LICENSE).
