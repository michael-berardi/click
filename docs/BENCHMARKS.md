# Click Benchmarks

All comparisons run each framework stock on identical hardware and identical 5-page markup.

## Hardware & Versions

- **Machine**: Apple M5 Max (18 CPU cores), macOS
- **Click**: `v0.7.3` (macOS Apple Silicon release binary, 1,882,880 B / 1.80 MiB)
- **Astro**: `v7.5.4` (stock `npm install astro@latest`, default config, Node.js v22.23.5, 176 MiB `node_modules`)
- **Measured**: 2026-12-28, with other work running on the machine (load average 11 to 15 before each run)
- **Reproduce**: run `bash bench/astro-vs-click.sh`; the figures are medians over three runs of it

## Methodology

1. Identical 5-page responsive site (`/`, `/work/`, `/services/`, `/about/`, `/contact/`) with shared layout, identical stylesheet, and identical 3-card grid per page (`bench/astro-vs-click.sh`).
2. **Build times**: in each run, 5 alternating cold builds (deleting `dist/`, `.astro/`, `.click-cache/` between builds) and 5 alternating warm builds. The medians cover all 15 builds:

   | Build times (ms) | Run 1 | Run 2 | Run 3 | Median |
   | --- | --- | --- | --- | ---: |
   | Click v0.7.3 cold | 82, 59, 53, 60, 53 | 58, 62, 55, 58, 60 | 49, 53, 57, 61, 59 | **58** |
   | Astro v7.5.4 cold | 2050, 477, 455, 519, 567 | 2030, 490, 526, 535, 534 | 2027, 510, 464, 519, 540 | **526** |
   | Click v0.7.3 warm | 33, 26, 26, 27, 27 | 30, 30, 28, 33, 34 | 30, 33, 30, 26, 37 | **30** |
   | Astro v7.5.4 warm | 518, 458, 479, 475, 460 | 533, 531, 523, 526, 566 | 546, 525, 507, 588, 506 | **523** |

   Click is **9.1× faster** cold and **17.4× faster** warm.
3. **HTTP serving**: Stock `astro preview --host 127.0.0.1` vs `click serve --host 127.0.0.1`, measured with `click bench` using HTTP/1.1 keep-alive (`Accept-Encoding: br, gzip`) at 16 concurrency (5,000 requests) and 1 concurrency (1,000 requests):

   | HTTP serving | Run 1 | Run 2 | Run 3 | Median |
   | --- | ---: | ---: | ---: | ---: |
   | Click, 16 clients, req/sec | 50,033 | 46,775 | 47,536 | **47,536** |
   | Astro, 16 clients, req/sec | 8,581 | 7,902 | 8,465 | **8,465** |
   | Click, 16 clients, p50 / p99 (µs) | 311 / 584 | 304 / 702 | 320 / 661 | **311 / 661** |
   | Astro, 16 clients, p50 / p99 (µs) | 1,740 / 4,205 | 1,901 / 4,567 | 1,745 / 3,976 | **1,745 / 4,205** |
   | Click, 1 client, req/sec | 22,355 | 21,138 | 20,310 | **21,138** |
   | Astro, 1 client, req/sec | 6,796 | 3,065 | 4,491 | **4,491** |
   | Click, 1 client, p50 / p99 (µs) | 43 / 88 | 45 / 97 | 47 / 82 | **45 / 88** |
   | Astro, 1 client, p50 / p99 (µs) | 129 / 327 | 229 / 3,276 | 206 / 446 | **206 / 446** |

   With 16 clients, Click serves **5.6×** the requests at **6.4× lower** p99. With one client, it serves **4.7×** the requests at **4.6× lower** p50 and **5.1× lower** p99.
4. **Memory**: After the requests, `ps -o rss=` reported medians of `246,688 KiB` (**240.9 MiB**) for `node` and `5,632 KiB` (**5.5 MiB**) for `click` (**43.8× less RAM**).
5. **Cross-platform verification (v0.6.0)**:
   - **Linux arm64**: 3-page `click build --strict` in **7 ms** (with Gzip precompression), verified natively on Debian 13 arm64.
   - **Linux x86_64**: 3-page `click build --strict` in **134 ms** (with Gzip precompression), verified on Debian 13 x86_64.
   - **Windows x86_64**: 3-page `click-windows-x86_64.exe build --strict` in **23 ms** (`14 ms` with `--target cloudflare`) using the built-in pure-Clack RFC 1952 Gzip encoder (zero external tools required).
6. **Real-world full-fidelity Lighthouse comparison**: Headless Chrome Lighthouse (`--only-categories=performance,accessibility,best-practices,seo`, Mobile & Desktop) comparing a live production Astro agency site against its full-fidelity `click port --capture-canvas` zero-JS build:
   - Mobile: Astro **42 / 100 / 100 / 100** (LCP 7.9 s, FCP 1.5 s, TBT 5,840 ms, SI 5.0 s, 496.5 KiB JS across 38 scripts, 857.7 KiB total) vs Click **99 / 100 / 100 / 100** (LCP 2.3 s, FCP 0.9 s, TBT 0 ms, SI 0.9 s, CLS 0, 0 B JS, 428.5 KiB total — 2.0× lighter)
   - Desktop: Astro **85 / 100 / 100 / 100** (LCP 1.0 s, FCP 0.7 s, TBT 240 ms, SI 2.3 s, 538.4 KiB JS across 45 scripts, 1,253.2 KiB total) vs Click **100 / 100 / 100 / 100** (LCP 0.5 s, FCP 0.2 s, TBT 0 ms, SI 0.3 s, CLS 0, 0 B JS, 392.8 KiB total — 3.2× lighter)
