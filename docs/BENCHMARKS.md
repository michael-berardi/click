# Click Benchmarks

All comparisons run each framework stock on identical hardware and identical 5-page markup.

## Hardware & Versions

- **Machine**: Apple M5 Max (18 CPU cores), macOS
- **Click**: `v0.6.0` (compiled with `clack build --release --strip`, 1,600,928 B / 1.53 MiB standalone binary)
- **Astro**: `v7.5.3` (stock `npm install astro@latest`, default config, Node.js runtime, 176 MiB `node_modules`)
- **Measured**: 2026-12-28
- **Reproduce**: run `bash bench/astro-vs-click.sh`

## Methodology

1. Identical 5-page responsive site (`/`, `/work/`, `/services/`, `/about/`, `/contact/`) with shared layout, identical stylesheet, and identical 3-card grid per page (`bench/astro-vs-click.sh`).
2. **Build times**: 5 alternating cold builds (deleting `dist/`, `.astro/`, `.click-cache/` between runs) and 5 alternating warm builds. Medians reported:
   - Click v0.6.0 cold: `90, 103, 100, 89, 62 ms` → median **90 ms**
   - Astro v7.5.3 cold: `4160, 2239, 1373, 1247, 1298 ms` → median **1,373 ms** (**15.3× faster**)
   - Click v0.6.0 warm: `44, 41, 37, 36, 40 ms` → median **40 ms**
   - Astro v7.5.3 warm: `1559, 1525, 1294, 1320, 1314 ms` → median **1,320 ms** (**33.0× faster**)
3. **HTTP serving**: Stock `astro preview --host 127.0.0.1` vs `click serve --host 127.0.0.1`, measured with `click bench` using HTTP/1.1 keep-alive (`Accept-Encoding: br, gzip`) at 16 concurrency (5,000 requests) and 1 concurrency (1,000 requests):
   - 16 concurrent: Click **47,718 req/sec** (`p50=287 µs`, `p99=1,020 µs`) vs Astro **2,238 req/sec** (`p50=2,709 µs`, `p99=63,218 µs`) — **21.3× higher throughput**, **62.0× lower p99 latency**
   - 1 client: Click **8,874 req/sec** (`p50=49 µs`, `p99=1,111 µs`) vs Astro **1,648 req/sec** (`p50=296 µs`, `p99=7,427 µs`) — **5.4× higher throughput**, **6.0× lower p50**, **6.7× lower p99**
4. **Memory**: `ps -o rss=` measured directly on the serving `node` (`248,064 KiB` = **242.3 MiB**) vs `click` (`5,568 KiB` = **5.4 MiB**) process after handling live HTTP requests (**44.6× less RAM**).
5. **Cross-platform verification (v0.6.0)**:
   - **Linux arm64**: 3-page `click build --strict` in **7 ms** (with Gzip precompression), verified natively on Debian 13 arm64.
   - **Linux x86_64**: 3-page `click build --strict` in **134 ms** (with Gzip precompression), verified on Debian 13 x86_64.
   - **Windows x86_64**: 3-page `click-windows-x86_64.exe build --strict` in **23 ms** (`14 ms` with `--target cloudflare`) using the built-in pure-Clack RFC 1952 Gzip encoder (zero external tools required).
6. **Real-world full-fidelity Lighthouse comparison**: Headless Chrome Lighthouse (`--only-categories=performance,accessibility,best-practices,seo`, Mobile & Desktop) comparing a live production Astro agency site against its full-fidelity `click port --capture-canvas` zero-JS build:
   - Mobile: Astro **42 / 100 / 100 / 100** (LCP 7.9 s, FCP 1.5 s, TBT 5,840 ms, SI 5.0 s, 496.5 KiB JS across 38 scripts, 857.7 KiB total) vs Click **99 / 100 / 100 / 100** (LCP 2.3 s, FCP 0.9 s, TBT 0 ms, SI 0.9 s, CLS 0, 0 B JS, 428.5 KiB total — 2.0× lighter)
   - Desktop: Astro **85 / 100 / 100 / 100** (LCP 1.0 s, FCP 0.7 s, TBT 240 ms, SI 2.3 s, 538.4 KiB JS across 45 scripts, 1,253.2 KiB total) vs Click **100 / 100 / 100 / 100** (LCP 0.5 s, FCP 0.2 s, TBT 0 ms, SI 0.3 s, CLS 0, 0 B JS, 392.8 KiB total — 3.2× lighter)
