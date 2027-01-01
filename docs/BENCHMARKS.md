# Click Benchmarks

All comparisons run each framework stock on identical hardware and identical 5-page markup.

## Hardware & Versions

- **Machine**: Apple M5 Max (18 CPU cores), macOS
- **Click**: `v0.9.0` (macOS Apple Silicon release binary, 2,555,656 B / 2.44 MiB)
- **Astro**: `v7.5.8` (stock `npm install astro@latest`, default config, 176 MiB `node_modules`)
- **Measured**: 2027-01-01, with other work running on the machine
- **Reproduce**: run `bash bench/astro-vs-click.sh`; the figures are medians over three runs of it

## Methodology

1. Identical 5-page responsive site (`/`, `/work/`, `/services/`, `/about/`, `/contact/`) with shared layout, identical stylesheet, and identical 3-card grid per page (`bench/astro-vs-click.sh`).
2. **Build times**: in each run, 5 alternating cold builds (deleting `dist/`, `.astro/`, `.click-cache/` between builds) and 5 alternating warm builds. The medians cover all 15 builds:

   | Build times (ms) | Run 1 | Run 2 | Run 3 | Median |
   | --- | --- | --- | --- | ---: |
   | Click v0.9.0 cold | 54, 34, 34, 37, 36 | 56, 38, 37, 37, 40 | 42, 34, 33, 41, 47 | **37** |
   | Astro v7.5.8 cold | 2198, 448, 434, 432, 430 | 2204, 482, 537, 570, 678 | 2123, 440, 479, 596, 619 | **537** |
   | Click v0.9.0 warm | 26, 26, 26, 24, 25 | 34, 26, 29, 34, 27 | 29, 28, 30, 33, 35 | **28** |
   | Astro v7.5.8 warm | 427, 430, 431, 421, 431 | 495, 497, 556, 491, 450 | 506, 468, 503, 506, 521 | **491** |

   Click is **14.5× faster** cold and **17.5× faster** warm.
3. **HTTP serving**: Stock `astro preview --host 127.0.0.1` vs `click serve --host 127.0.0.1`, measured with `click bench` using HTTP/1.1 keep-alive (`Accept-Encoding: br, gzip`) at 16 concurrency (5,000 requests) and 1 concurrency (1,000 requests):

   | HTTP serving | Run 1 | Run 2 | Run 3 | Median |
   | --- | ---: | ---: | ---: | ---: |
   | Click, 16 clients, req/sec | 137,303 | 120,620 | 125,618 | **125,618** |
   | Astro, 16 clients, req/sec | 12,133 | 9,515 | 9,463 | **9,515** |
   | Click, 16 clients, p50 / p99 (µs) | 110 / 190 | 126 / 223 | 122 / 200 | **122 / 200** |
   | Astro, 16 clients, p50 / p99 (µs) | 1,177 / 3,145 | 1,528 / 4,276 | 1,541 / 3,674 | **1,528 / 3,674** |
   | Click, 1 client, req/sec | 54,265 | 51,687 | 41,537 | **51,687** |
   | Astro, 1 client, req/sec | 6,830 | 5,195 | 5,897 | **5,897** |
   | Click, 1 client, p50 / p99 (µs) | 16 / 33 | 17 / 45 | 19 / 71 | **17 / 45** |
   | Astro, 1 client, p50 / p99 (µs) | 134 / 360 | 174 / 402 | 146 / 420 | **146 / 402** |

   With 16 clients, Click serves **13.2×** the requests at **18.4× lower** p99. With one client, it serves **8.8×** the requests at **8.6× lower** p50 and **8.9× lower** p99.
4. **Memory**: After the requests, `ps -o rss=` reported medians of `247,888 KiB` (**242.1 MiB**) for `node` and `6,064 KiB` (**5.9 MiB**) for `click` (**40.9× less RAM**).
5. **Cross-platform verification (v0.6.0)**:
   - **Linux arm64**: 3-page `click build --strict` in **7 ms** (with Gzip precompression), verified natively on Debian 13 arm64.
   - **Linux x86_64**: 3-page `click build --strict` in **134 ms** (with Gzip precompression), verified on Debian 13 x86_64.
   - **Windows x86_64**: 3-page `click-windows-x86_64.exe build --strict` in **23 ms** (`14 ms` with `--target cloudflare`) using the built-in pure-Clack RFC 1952 Gzip encoder (zero external tools required).
6. **Real-world full-fidelity Lighthouse comparison**: Headless Chrome Lighthouse (`--only-categories=performance,accessibility,best-practices,seo`, Mobile & Desktop) comparing a live production Astro agency site against its full-fidelity `click port --capture-canvas` zero-JS build:
   - Mobile: Astro **42 / 100 / 100 / 100** (LCP 7.9 s, FCP 1.5 s, TBT 5,840 ms, SI 5.0 s, 496.5 KiB JS across 38 scripts, 857.7 KiB total) vs Click **99 / 100 / 100 / 100** (LCP 2.3 s, FCP 0.9 s, TBT 0 ms, SI 0.9 s, CLS 0, 0 B JS, 428.5 KiB total — 2.0× lighter)
   - Desktop: Astro **85 / 100 / 100 / 100** (LCP 1.0 s, FCP 0.7 s, TBT 240 ms, SI 2.3 s, 538.4 KiB JS across 45 scripts, 1,253.2 KiB total) vs Click **100 / 100 / 100 / 100** (LCP 0.5 s, FCP 0.2 s, TBT 0 ms, SI 0.3 s, CLS 0, 0 B JS, 392.8 KiB total — 3.2× lighter)
