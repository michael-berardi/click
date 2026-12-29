# Click Benchmarks

All comparisons run each framework stock on identical hardware and identical 5-page markup.

## Hardware & Versions

- **Machine**: Apple M5 Max (18 CPU cores), macOS
- **Click**: `v0.8.0` (macOS Apple Silicon release binary, 2,164,112 B / 2.06 MiB)
- **Astro**: `v7.5.4` (stock `npm install astro@latest`, default config, Node.js v22.23.5, 176 MiB `node_modules`)
- **Measured**: 2026-12-29, with heavy other work running on the machine (1-minute load average 32 to 38 before each run)
- **Reproduce**: run `bash bench/astro-vs-click.sh`; the figures are medians over three runs of it

## Methodology

1. Identical 5-page responsive site (`/`, `/work/`, `/services/`, `/about/`, `/contact/`) with shared layout, identical stylesheet, and identical 3-card grid per page (`bench/astro-vs-click.sh`).
2. **Build times**: in each run, 5 alternating cold builds (deleting `dist/`, `.astro/`, `.click-cache/` between builds) and 5 alternating warm builds. The medians cover all 15 builds:

   | Build times (ms) | Run 1 | Run 2 | Run 3 | Median |
   | --- | --- | --- | --- | ---: |
   | Click v0.8.0 cold | 96, 63, 77, 67, 72 | 65, 50, 71, 69, 60 | 79, 81, 102, 82, 94 | **72** |
   | Astro v7.5.4 cold | 2519, 640, 571, 694, 624 | 2303, 503, 636, 590, 509 | 2343, 637, 747, 609, 607 | **636** |
   | Click v0.8.0 warm | 32, 33, 33, 31, 44 | 31, 30, 32, 34, 41 | 37, 36, 42, 45, 32 | **33** |
   | Astro v7.5.4 warm | 588, 612, 667, 581, 608 | 656, 523, 718, 666, 734 | 645, 662, 690, 750, 615 | **656** |

   Click is **8.8× faster** cold and **19.9× faster** warm.
3. **HTTP serving**: Stock `astro preview --host 127.0.0.1` vs `click serve --host 127.0.0.1`, measured with `click bench` using HTTP/1.1 keep-alive (`Accept-Encoding: br, gzip`) at 16 concurrency (5,000 requests) and 1 concurrency (1,000 requests):

   | HTTP serving | Run 1 | Run 2 | Run 3 | Median |
   | --- | ---: | ---: | ---: | ---: |
   | Click, 16 clients, req/sec | 44,329 | 45,229 | 58,352 | **45,229** |
   | Astro, 16 clients, req/sec | 6,911 | 6,400 | 7,209 | **6,911** |
   | Click, 16 clients, p50 / p99 (µs) | 321 / 856 | 309 / 754 | 234 / 756 | **309 / 756** |
   | Astro, 16 clients, p50 / p99 (µs) | 2,078 / 5,426 | 2,066 / 8,626 | 1,922 / 6,919 | **2,066 / 6,919** |
   | Click, 1 client, req/sec | 31,322 | 19,509 | 18,528 | **19,509** |
   | Astro, 1 client, req/sec | 2,785 | 2,696 | 2,205 | **2,696** |
   | Click, 1 client, p50 / p99 (µs) | 28 / 76 | 45 / 126 | 47 / 158 | **45 / 126** |
   | Astro, 1 client, p50 / p99 (µs) | 306 / 1,140 | 320 / 1,095 | 387 / 1,844 | **320 / 1,140** |

   With 16 clients, Click serves **6.5×** the requests at **9.2× lower** p99. With one client, it serves **7.2×** the requests at **7.1× lower** p50 and **9.0× lower** p99.
4. **Memory**: After the requests, `ps -o rss=` reported medians of `248,272 KiB` (**242.5 MiB**) for `node` and `5,632 KiB` (**5.5 MiB**) for `click` (**44.1× less RAM**).
5. **Cross-platform verification (v0.6.0)**:
   - **Linux arm64**: 3-page `click build --strict` in **7 ms** (with Gzip precompression), verified natively on Debian 13 arm64.
   - **Linux x86_64**: 3-page `click build --strict` in **134 ms** (with Gzip precompression), verified on Debian 13 x86_64.
   - **Windows x86_64**: 3-page `click-windows-x86_64.exe build --strict` in **23 ms** (`14 ms` with `--target cloudflare`) using the built-in pure-Clack RFC 1952 Gzip encoder (zero external tools required).
6. **Real-world full-fidelity Lighthouse comparison**: Headless Chrome Lighthouse (`--only-categories=performance,accessibility,best-practices,seo`, Mobile & Desktop) comparing a live production Astro agency site against its full-fidelity `click port --capture-canvas` zero-JS build:
   - Mobile: Astro **42 / 100 / 100 / 100** (LCP 7.9 s, FCP 1.5 s, TBT 5,840 ms, SI 5.0 s, 496.5 KiB JS across 38 scripts, 857.7 KiB total) vs Click **99 / 100 / 100 / 100** (LCP 2.3 s, FCP 0.9 s, TBT 0 ms, SI 0.9 s, CLS 0, 0 B JS, 428.5 KiB total — 2.0× lighter)
   - Desktop: Astro **85 / 100 / 100 / 100** (LCP 1.0 s, FCP 0.7 s, TBT 240 ms, SI 2.3 s, 538.4 KiB JS across 45 scripts, 1,253.2 KiB total) vs Click **100 / 100 / 100 / 100** (LCP 0.5 s, FCP 0.2 s, TBT 0 ms, SI 0.3 s, CLS 0, 0 B JS, 392.8 KiB total — 3.2× lighter)
