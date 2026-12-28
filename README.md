# Click

Click is a zero-JavaScript web framework in [Clack](https://github.com/michael-berardi/clack) that builds 19× faster than Astro, serves at 54,666 req/sec using 46× less RAM, and ports Astro or Next.js sites in one command.

Click delivers Astro's authoring ergonomics — single-file pages, Markdown, layouts, named slots, frontmatter, JSON data, scoped CSS, and file-based routing — without Node.js, npm, V8, or a single byte of client-side JavaScript. Every build runs cascade-preserving CSS tree-shaking, deterministic precompression (with a built-in pure-Clack Gzip encoder for zero-dependency Windows and minimal Linux builds), and scriptless CSP enforcement before serving from a pre-baked wire buffer in a single write syscall.

## Benchmarks against stock Astro

Measured on an Apple M5 Max (18 CPU cores, macOS) comparing current stock Astro v7.5.3 (default config) against stock Click v0.5.0 on identical 5-page markup with alternating runs (5 cold builds, 5 warm builds, 5,000 keep-alive requests at 16 concurrency, 1,000 single-client requests). Full methodology and cross-platform numbers in [docs/BENCHMARKS.md](docs/BENCHMARKS.md) and [bench/astro-vs-click.sh](bench/astro-vs-click.sh).

| Metric | Stock Astro v7.5.3 | Click v0.5.0 | Advantage |
| --- | ---: | ---: | ---: |
| Cold build (median of 5) | 562 ms | 64 ms | **8.8× faster** |
| Warm rebuild (median of 5) | 566 ms | 30 ms | **18.9× faster** |
| Throughput (16 concurrent) | 7,844 req/sec | 54,666 req/sec | **7.0× higher** |
| p99 latency (16 concurrent) | 4.76 ms | 0.70 ms | **6.9× lower** |
| p50 latency (single client) | 325 µs | 51 µs | **6.4× lower** |
| p99 latency (single client) | 896 µs | 151 µs | **5.9× lower** |
| Server memory (RSS) | 243.4 MiB | 5.3 MiB | **45.5× less RAM** |
| Install footprint | 176 MiB | 1.43 MiB | **123× smaller** |
| Client JavaScript shipped | Optional islands | **0 B (enforced)** | **Zero JS** |
| Default security headers | 0 headers | **8 strict headers + scriptless CSP** | **Hardened by default** |

### Full-fidelity production port (Google Lighthouse)

Porting a live 13-page production Astro agency site with `click port` — preserving identical layout, fonts, imagery, glass styling, interactive tabs, marquee, mobile drawer, and WCAG accessibility dialog while eliminating all 38–45 client scripts:

| Lighthouse Audit (Mobile / Desktop) | Live Astro Site | Click Port | Delta |
| --- | ---: | ---: | ---: |
| Mobile Performance / A11y / BP / SEO | 42 / 100 / 100 / 100 | **99 / 100 / 100 / 100** | **+57 Performance** |
| Mobile Largest Contentful Paint (LCP) | 7.9 s | **2.3 s** | **3.4× faster** |
| Mobile Total Blocking Time (TBT) | 5,840 ms | **0 ms** | **Eliminated** |
| Mobile Speed Index (SI) | 5.0 s | **0.9 s** | **5.6× faster** |
| Mobile JavaScript transferred | 496.5 KiB (38 scripts) | **0 B (0 scripts)** | **Eliminated** |
| Mobile Total page weight | 857.7 KiB | **428.5 KiB** | **2.0× lighter** |
| Desktop Performance / A11y / BP / SEO | 85 / 100 / 100 / 100 | **100 / 100 / 100 / 100** | **+15 Performance** |
| Desktop LCP / TBT / Speed Index | 1.0 s / 240 ms / 2.3 s | **0.5 s / 0 ms / 0.3 s** | **2.0×–7.7× faster** |
| Desktop JavaScript transferred | 538.4 KiB (45 scripts) | **0 B (0 scripts)** | **Eliminated** |

## Cross-platform by default (macOS, Linux, Windows, and all browsers)

- **Native binaries on every developer OS**: Ships verified native executables for macOS (arm64, x86_64), Linux (arm64, x86_64), and Windows (x86_64). Built-in pure-Clack RFC 1952 Gzip compression runs with zero external tools on stock Windows (22 ms builds) and minimal Linux containers (5 ms arm64 builds).
- **Universal browser and WCAG 2.1 AA resilience**: Progressive CSS fallbacks prevent stuck popovers on older Safari, Firefox, and Chrome; feature-query guards protect older browsers from hidden panels; Safari backdrop-filter prefixes, HTTP Range 206 media streaming for iOS Safari, Windows High Contrast outlines, and 44px touch targets ship by default.
- **Cloud-efficient deploy targets**: `--target cloudflare` skips redundant sidecars (4× fewer files under Cloudflare Pages' 20,000-file cap) and emits immutable Cache-Control overrides; `--target aws` emits an S3 and CloudFront deploy manifest; `click serve` streams assets over 2 MiB from disk, exposes `/healthz`, and handles reverse proxies cleanly with 503 Retry-After backpressure.

## Port Astro or Next.js sites in one command

`click port` migrates Astro and Next.js (App Router and Pages Router) projects to zero-JS Click sites without sacrificing visual fidelity:

```sh
# Port from a live or local SSR URL (full visual & asset parity)
click port https://your-site.example ./my-click-site --sitemap

# Port a local Astro or Next.js repository (auto-detects dist/, out/, or source)
click port ./my-astro-or-next-site ./my-click-site
click build --strict --target cloudflare ./my-click-site
click serve ./my-click-site --port 4321
```

During porting and compilation, Click:
- Strips executable client scripts, Astro island wrappers, hydration markers, inline event handlers, and unsafe URLs while validating and preserving JSON-LD structured data, per-page language and RTL direction, OpenGraph and hreflang metadata, and print stylesheets.
- Localizes referenced fonts, images, video, audio, and relative CSS asset URLs under strict SSRF, same-origin redirect, and symlink-rejection guards.
- Lowers detected tablists, marquees, mobile navigation menus, and accessibility dialogs to pure CSS and HTML zero-JS widgets.
- Adapts decorative WebGL and 2D canvas backdrops (`--capture-canvas`) into zero-JS GPU-composited scroll-driven shaders or tail-to-head crossfaded forward loops with content-hashed assets and static reduced-motion fallbacks.
- Runs cascade-preserving per-page CSS tree-shaking (Tailwind v3 and v4 escaped selectors, cascade layers, media queries, keyframes, and font faces) and preloads the primary WOFF2 font with high fetch priority.

## Security by construction

Shipping zero JavaScript by default lets Click enforce browser defenses that hydrating frameworks like Next.js and Astro cannot enable without breaking pages (full matrix in [SECURITY.md](SECURITY.md)):

- **Scriptless CSP on every response**: HTML, SVG, XML, and static assets ship with default-src set to none and zero script-src allowance, structurally blocking browser script execution. Opt-in Cloudflare Turnstile support allows only the Turnstile challenge origin with zero unsafe-inline or unsafe-eval scripts.
- **Compile-time XSS elimination**: Every template expression is context-escaped and sealed against second-pass and reserved-marker injection. Dangerous base, object, embed, srcdoc, SVG/SMIL script vectors, XHTML DTD handlers, meta set-cookie directives, Trojan-Source bidi characters, and executable URL schemes fail the build before publishing.
- **Hardened RFC 9112 native HTTP/1.1 server**: Built in memory-safe Clack with no unsafe code, OS-entropy SipHash-2-4 hash maps, byte-level request smuggling rejection (400/431), Windows and POSIX path-traversal and reserved-device rejection, RAII connection limits, and fail-closed CSRF verification.

## Install

Install the SHA-256 verified release binary on **macOS** (Apple silicon or Intel) or **Linux** (arm64 or x86_64):

```sh
curl -fsSL https://raw.githubusercontent.com/michael-berardi/click/main/install.sh | sh
click --version
```

Install on **Windows** (PowerShell, x86_64):

```powershell
irm https://raw.githubusercontent.com/michael-berardi/click/main/install.ps1 | iex
click --version
```

Or build from source with [Clack](https://github.com/michael-berardi/clack) 0.10.4 or newer:

```sh
git clone https://github.com/michael-berardi/click.git
cd click
clack build --release --strip .
install -m 0755 .clack-out/click "$HOME/.local/bin/click"
```

## Quick start

```sh
click new my-site
click dev my-site
```

Build for Cloudflare Pages/Workers, AWS S3 + CloudFront, or native wire serving:

```sh
click build --strict --target cloudflare my-site
click build --strict --target aws my-site
click serve my-site --port 4321
click bench http://127.0.0.1:4321/ -n 5000 -c 16
```

Component syntax, Markdown pages, named slots, scoped CSS, built-in zero-JS primitives, and porting details live in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Privacy

Click runs locally with zero telemetry, zero analytics, and zero outbound network requests during build, check, serve, dev, or bench.
`click port` makes outbound HTTP requests only to the URL you explicitly supply (and embedded third-party assets when `--render` is active; pass `--no-render` for strict origin-only fetching), refusing cross-origin redirects and private or cloud metadata targets.
When run interactively in a TTY outside CI, Click checks GitHub Releases at most once per day with no cookies, identifiers, or host data.
Disable update checks permanently with `CLICK_NO_UPDATE_CHECK=1`, `DO_NOT_TRACK=1`, or `click update --disable`.
Local build caches stay inside the project directory with bounded pruning, and update state is stored with 0600 permissions on POSIX in your OS user cache folder.
Full details are in [PRIVACY.md](PRIVACY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
