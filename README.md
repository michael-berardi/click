# Click

Click is a zero-JavaScript web framework built in [Clack](https://github.com/michael-berardi/clack) that serves precompressed wire responses at 43,289 req/sec, 34 µs median latency, and 3.0 MiB RAM with scriptless CSP security.

Click delivers the component authoring ergonomics of Astro — single-file pages, layouts, slots, frontmatter, JSON data, scoped CSS, and file-based routing — without Node.js, npm, V8, or a single byte of client-side JavaScript. Every interactive pattern compiles to native HTML and modern CSS, every route precompresses in parallel with Brotli-11, Zstd-19, and Gzip-9, and every response is pre-baked into a contiguous wire buffer served in one write syscall.

## Benchmarks against stock Astro

Measured on an Apple M5 Max (18 CPU cores, macOS) comparing stock Astro v5.18.2 (default config) against stock Click v0.1.2 on an identical 5-page site with alternating runs (5 cold builds, 5 warm builds, 5,000 keep-alive requests at 16 concurrency, 1,000 single-client requests). Full methodology and harness in [docs/BENCHMARKS.md](docs/BENCHMARKS.md) and [bench/astro-vs-click.sh](bench/astro-vs-click.sh).

| Metric | Stock Astro v5.18.2 | Click v0.1.2 | Advantage |
| --- | ---: | ---: | ---: |
| Cold build (median of 5) | 2,320 ms | 51 ms | **45.5× faster** |
| Warm rebuild (median of 5) | 1,812 ms | 19 ms | **95.4× faster** |
| Throughput (16 concurrent) | 5,896 req/sec | 43,289 req/sec | **7.3× higher** |
| p99 latency (16 concurrent) | 9.58 ms | 0.71 ms | **13.5× lower** |
| p50 latency (single client) | 259 µs | 34 µs | **7.6× lower** |
| p99 latency (single client) | 1,001 µs | 92 µs | **10.9× lower** |
| Server memory (RSS) | 126.8 MiB | 3.0 MiB | **42.3× less RAM** |
| Install footprint | 151 MiB | 623 KiB | **248× smaller** |
| Client JavaScript shipped | Optional islands | **0 B (enforced)** | **Zero JS** |
| Default security headers | 0 headers | **8 strict headers + scriptless CSP** | **Hardened by default** |

### Production site port (Google Lighthouse)

Porting a multi-section production agency site from Astro (37 script requests, 341.8 KiB JS transferred, 711.6 KiB total) to Click (0 script requests, 0 B JS, 8.3 KiB Brotli HTML and inline CSS fitting inside a single TCP initial congestion window):

| Lighthouse Audit (Mobile) | Production Astro | Click v0.1.2 | Delta |
| --- | ---: | ---: | ---: |
| Performance / A11y / Best Practices / SEO | 74 / 100 / 100 / 100 | **100 / 100 / 100 / 100** | **+26 Performance** |
| Largest Contentful Paint (LCP) | 5.8 s | **0.9 s** | **6.4× faster** |
| First Contentful Paint (FCP) | 1.4 s | **0.7 s** | **2.0× faster** |
| Total Blocking Time (TBT) | 250 ms | **0 ms** | **Zero blocking** |
| Speed Index (SI) | 2.5 s | **0.7 s** | **3.6× faster** |
| JavaScript transferred | 341.8 KiB (37 scripts) | **0 B (0 scripts)** | **Eliminated** |
| Total page weight | 711.6 KiB | **141.8 KiB** | **5.0× lighter** |

## Security by construction

Shipping zero JavaScript by default lets Click enforce browser defenses that hydrating frameworks cannot enable without breaking pages:

- **Scriptless CSP on every response**: HTML, SVG, XML, and static assets all ship with default-src set to none and no script-src allowance, structurally blocking browser script execution.
- **Compile-time XSS elimination**: Every template expression is context-escaped and sealed against second-pass injection. Unquoted dynamic attributes, inline event handlers, srcdoc attributes, and executable URL schemes (including HTML-entity obfuscation) fail the build.
- **Tag-tokenizer static auditor**: Every compiled HTML page and public HTML or SVG asset is audited before Click atomically swaps the staging build into the output directory, catching security regressions and WCAG 2.1 AA omissions before anything publishes.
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

Component syntax, built-in zero-JS primitives (scroll progress bar, WCAG 2.1 AA Accessibility Options dialog, escaped JSON-LD), and deployment details live in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Privacy

Click runs locally with zero telemetry, zero analytics, and zero outbound network requests during `new`, `build`, `check`, `serve`, `dev`, or `bench`.
When run interactively in a TTY outside CI, it checks GitHub Releases at most once per day with no cookies, identifiers, or host data.
Disable update checks permanently with `CLICK_NO_UPDATE_CHECK=1`, `DO_NOT_TRACK=1`, or `click update --disable`.
Local build caches stay inside the project directory, and update state is stored with 0600 permissions in your user cache folder.
Full details are in [PRIVACY.md](PRIVACY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
