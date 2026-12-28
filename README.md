# Click

Click is a zero-JavaScript web framework in [Clack](https://github.com/michael-berardi/clack) that builds 18× faster than Astro, serves at 46,327 req/sec using 51× less RAM, and ports Astro or Next.js sites in one command.

Click delivers Astro's authoring ergonomics — single-file pages, layouts, slots, frontmatter, JSON data, scoped CSS, and file-based routing — without Node.js, npm, V8, or a single byte of client-side JavaScript. Every page undergoes cascade-preserving CSS tree-shaking, parallel Brotli-11/Zstd-19/Gzip-9 precompression, and scriptless CSP enforcement before serving from a pre-baked wire buffer in a single write syscall.

## Benchmarks against stock Astro

Measured on an Apple M5 Max (18 CPU cores, macOS) comparing current stock Astro v7.5.3 (default config) against stock Click v0.4.0 on identical 5-page markup with alternating runs (5 cold builds, 5 warm builds, 5,000 keep-alive requests at 16 concurrency, 1,000 single-client requests). Full methodology and harness in [docs/BENCHMARKS.md](docs/BENCHMARKS.md) and [bench/astro-vs-click.sh](bench/astro-vs-click.sh).

| Metric | Stock Astro v7.5.3 | Click v0.4.0 | Advantage |
| --- | ---: | ---: | ---: |
| Cold build (median of 5) | 643 ms | 63 ms | **10.2× faster** |
| Warm rebuild (median of 5) | 599 ms | 33 ms | **18.2× faster** |
| Throughput (16 concurrent) | 8,308 req/sec | 46,327 req/sec | **5.6× higher** |
| p99 latency (16 concurrent) | 4.62 ms | 0.67 ms | **6.9× lower** |
| p50 latency (single client) | 214 µs | 28 µs | **7.6× lower** |
| p99 latency (single client) | 655 µs | 107 µs | **6.1× lower** |
| Server memory (RSS) | 242.1 MiB | 4.7 MiB | **51.1× less RAM** |
| Install footprint | 176 MiB | 1.28 MiB | **137× smaller** |
| Client JavaScript shipped | Optional islands | **0 B (enforced)** | **Zero JS** |
| Default security headers | 0 headers | **8 strict headers + scriptless CSP** | **Hardened by default** |

### Full-fidelity production port (Google Lighthouse)

Porting a live 13-page production Astro agency site with `click port` — preserving identical layout, fonts, imagery, glass styling, interactive tabs, marquee, mobile drawer, and WCAG accessibility dialog while eliminating all 38–45 client scripts:

| Lighthouse Audit (Mobile / Desktop) | Live Astro Site | Click v0.4.0 Port | Delta |
| --- | ---: | ---: | ---: |
| Mobile Performance / A11y / BP / SEO | 42 / 100 / 100 / 100 | **99 / 100 / 100 / 100** | **+57 Performance** |
| Mobile Largest Contentful Paint (LCP) | 7.9 s | **2.1 s** | **3.8× faster** |
| Mobile Total Blocking Time (TBT) | 5,840 ms | **70 ms** | **83.4× lower** |
| Mobile Speed Index (SI) | 5.0 s | **1.0 s** | **5.0× faster** |
| Mobile JavaScript transferred | 496.5 KiB (38 scripts) | **0 B (0 scripts)** | **Eliminated** |
| Mobile Total page weight | 857.7 KiB | **330.5 KiB** | **2.6× lighter** |
| Desktop Performance / A11y / BP / SEO | 85 / 100 / 100 / 100 | **100 / 100 / 100 / 100** | **+15 Performance** |
| Desktop LCP / TBT / Speed Index | 1.0 s / 240 ms / 2.3 s | **0.4 s / 0 ms / 0.3 s** | **2.5×–7.7× faster** |
| Desktop JavaScript transferred | 538.4 KiB (45 scripts) | **0 B (0 scripts)** | **Eliminated** |

## Port Astro or Next.js sites in one command

`click port` migrates Astro and Next.js (App Router and Pages Router) projects to zero-JS Click sites without sacrificing visual fidelity:

```sh
# Port from a live or local SSR URL (full visual & asset parity)
click port https://your-site.example ./my-click-site --routes /,/work,/about

# Port a local Astro or Next.js repository (auto-detects dist/, out/, or source)
click port ./my-astro-or-next-site ./my-click-site
click build --strict ./my-click-site
click serve ./my-click-site --port 4321
```

During porting and compilation, Click:
- Strips executable client scripts, Astro island wrappers, hydration markers, inline event handlers, and unsafe URLs while preserving JSON-LD structured data.
- Localizes referenced fonts, images, and icons under strict same-origin redirect and symlink-rejection guards.
- Lowers detected tablists, marquees, mobile navigation menus, and accessibility dialogs to pure CSS and HTML zero-JS widgets.
- Adapts decorative WebGL/2D `<canvas>` backdrops (`--capture-canvas`) into zero-JS GPU-composited scroll-driven shaders (`@property` + `animation-timeline: scroll(root)`) or tail-to-head crossfaded forward loops with full static `prefers-reduced-motion` fallback.
- Runs cascade-preserving per-page CSS tree-shaking (Tailwind v3 and v4 escaped selectors, cascade layers, media queries, keyframes, and font faces) and preloads the primary WOFF2 font with high fetch priority.

## Security by construction

Shipping zero JavaScript by default lets Click enforce browser defenses that hydrating frameworks cannot enable without breaking pages:

- **Scriptless CSP on every response**: HTML, SVG, XML, and static assets all ship with default-src set to none and no script-src allowance, structurally blocking browser script execution.
- **Compile-time XSS elimination**: Every template expression is context-escaped and sealed against second-pass injection. Unquoted dynamic attributes, inline event handlers, srcdoc attributes, SMIL animations targeting links or events, meta-refresh script URLs, and executable URL schemes fail the build.
- **Tag-tokenizer static auditor**: Every compiled HTML page and public HTML, SVG, XML, or XHTML asset is audited before Click atomically swaps the staging build into the output directory, catching security regressions and WCAG 2.1 AA omissions before anything publishes.
- **Hardened native HTTP server**: Built in memory-safe Clack with no unsafe code, OS-entropy SipHash-2-4 hash maps, strict HTTP request framing against smuggling, path-traversal and symlink rejection, total header deadlines, per-IP connection caps, content-hash weak ETags, and fail-closed CSRF checks.

## Install

Install the SHA-256 verified release binary on macOS (Apple silicon or Intel) or Linux:

```sh
curl -fsSL https://raw.githubusercontent.com/michael-berardi/click/main/install.sh | sh
click --version
```

Or build from source with [Clack](https://github.com/michael-berardi/clack) 0.10.4 or newer:

```sh
git clone https://github.com/michael-berardi/click.git
cd click
clack build --release .
install -m 0755 .clack-out/click "$HOME/.local/bin/click"
```

## Quick start

```sh
click new my-site
click dev my-site
```

Build for production with parallel Brotli-11, Zstd-19, and Gzip-9 precompression, Cloudflare Pages security headers, sitemap, and robots.txt:

```sh
click build --strict my-site
click serve my-site --port 4321
click bench http://127.0.0.1:4321/ -n 5000 -c 16
```

Component syntax, built-in zero-JS primitives (scroll progress bar, WCAG 2.1 AA Accessibility Options dialog, escaped JSON-LD), CSS tree-shaking, and porting details live in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Privacy

Click runs locally with zero telemetry, zero analytics, and zero outbound network requests during `new`, `build`, `check`, `serve`, `dev`, or `bench`.
`click port` makes outbound HTTP requests only to the exact URL origin you explicitly supply, refusing cross-origin redirects and private-address targets.
When run interactively in a TTY outside CI, Click checks GitHub Releases at most once per day with no cookies, identifiers, or host data.
Disable update checks permanently with `CLICK_NO_UPDATE_CHECK=1`, `DO_NOT_TRACK=1`, or `click update --disable`.
Local build caches stay inside the project directory, and update state is stored with 0600 permissions in your user cache folder.
Full details are in [PRIVACY.md](PRIVACY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
