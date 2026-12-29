# Click Benchmarks

All comparisons run each framework stock on identical hardware and identical 5-page markup.

## Hardware & Versions

- **Machine**: Apple M5 Max (18 CPU cores), macOS
- **Click**: `v0.8.0` (macOS Apple Silicon release binary, 2,164,112 B / 2.06 MiB)
- **Astro**: `v7.5.4` (stock `npm install astro@latest`, default config, Node.js v22.23.5, 176 MiB `node_modules`)
- **Measured**: 2026-12-29, with other work running on the machine (1-minute load average 17 to 21 before each run)
- **Reproduce**: run `bash bench/astro-vs-click.sh`; the figures are medians over three runs of it

## Methodology

1. Identical 5-page responsive site (`/`, `/work/`, `/services/`, `/about/`, `/contact/`) with shared layout, identical stylesheet, and identical 3-card grid per page (`bench/astro-vs-click.sh`).
2. **Build times**: in each run, 5 alternating cold builds (deleting `dist/`, `.astro/`, `.click-cache/` between builds) and 5 alternating warm builds. The medians cover all 15 builds:

   | Build times (ms) | Run 1 | Run 2 | Run 3 | Median |
   | --- | --- | --- | --- | ---: |
   | Click v0.8.0 cold | 86, 59, 52, 52, 61 | 77, 54, 62, 53, 54 | 52, 59, 48, 59, 52 | **54** |
   | Astro v7.5.4 cold | 2295, 479, 490, 479, 479 | 2164, 456, 449, 451, 458 | 2165, 489, 497, 504, 531 | **489** |
   | Click v0.8.0 warm | 33, 29, 30, 27, 26 | 28, 28, 29, 28, 28 | 32, 30, 31, 31, 33 | **29** |
   | Astro v7.5.4 warm | 481, 473, 464, 467, 474 | 463, 461, 464, 463, 459 | 533, 533, 491, 526, 522 | **473** |

   Click is **9.1× faster** cold and **16.3× faster** warm.
3. **HTTP serving**: Stock `astro preview --host 127.0.0.1` vs `click serve --host 127.0.0.1`, measured with `click bench` using HTTP/1.1 keep-alive (`Accept-Encoding: br, gzip`) at 16 concurrency (5,000 requests) and 1 concurrency (1,000 requests):

   | HTTP serving | Run 1 | Run 2 | Run 3 | Median |
   | --- | ---: | ---: | ---: | ---: |
   | Click, 16 clients, req/sec | 48,670 | 46,495 | 45,012 | **46,495** |
   | Astro, 16 clients, req/sec | 11,797 | 11,896 | 9,062 | **11,797** |
   | Click, 16 clients, p50 / p99 (µs) | 306 / 711 | 337 / 594 | 344 / 627 | **337 / 627** |
   | Astro, 16 clients, p50 / p99 (µs) | 1,227 / 3,090 | 1,212 / 3,606 | 1,554 / 4,201 | **1,227 / 3,606** |
   | Click, 1 client, req/sec | 32,506 | 34,395 | 34,341 | **34,341** |
   | Astro, 1 client, req/sec | 6,114 | 6,484 | 5,920 | **6,114** |
   | Click, 1 client, p50 / p99 (µs) | 29 / 71 | 28 / 48 | 28 / 57 | **28 / 57** |
   | Astro, 1 client, p50 / p99 (µs) | 145 / 376 | 142 / 292 | 151 / 392 | **145 / 376** |

   With 16 clients, Click serves **3.9×** the requests at **5.8× lower** p99. With one client, it serves **5.6×** the requests at **5.2× lower** p50 and **6.6× lower** p99.
4. **Memory**: After the requests, `ps -o rss=` reported medians of `245,632 KiB` (**239.9 MiB**) for `node` and `5,664 KiB` (**5.5 MiB**) for `click` (**43.4× less RAM**).
5. **Cross-platform verification (v0.6.0)**:
   - **Linux arm64**: 3-page `click build --strict` in **7 ms** (with Gzip precompression), verified natively on Debian 13 arm64.
   - **Linux x86_64**: 3-page `click build --strict` in **134 ms** (with Gzip precompression), verified on Debian 13 x86_64.
   - **Windows x86_64**: 3-page `click-windows-x86_64.exe build --strict` in **23 ms** (`14 ms` with `--target cloudflare`) using the built-in pure-Clack RFC 1952 Gzip encoder (zero external tools required).
6. **Real-world full-fidelity Lighthouse comparison**: Headless Chrome Lighthouse (`--only-categories=performance,accessibility,best-practices,seo`, Mobile & Desktop) comparing a live production Astro agency site against its full-fidelity `click port --capture-canvas` zero-JS build:
   - Mobile: Astro **42 / 100 / 100 / 100** (LCP 7.9 s, FCP 1.5 s, TBT 5,840 ms, SI 5.0 s, 496.5 KiB JS across 38 scripts, 857.7 KiB total) vs Click **99 / 100 / 100 / 100** (LCP 2.3 s, FCP 0.9 s, TBT 0 ms, SI 0.9 s, CLS 0, 0 B JS, 428.5 KiB total — 2.0× lighter)
   - Desktop: Astro **85 / 100 / 100 / 100** (LCP 1.0 s, FCP 0.7 s, TBT 240 ms, SI 2.3 s, 538.4 KiB JS across 45 scripts, 1,253.2 KiB total) vs Click **100 / 100 / 100 / 100** (LCP 0.5 s, FCP 0.2 s, TBT 0 ms, SI 0.3 s, CLS 0, 0 B JS, 392.8 KiB total — 3.2× lighter)
