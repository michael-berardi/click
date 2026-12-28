# Click Benchmarks

All comparisons run each framework stock on identical hardware and identical 5-page markup.

## Hardware & Versions

- **Machine**: Apple M5 Max (18 CPU cores), macOS
- **Click**: `v0.7.1` (macOS Apple Silicon release binary, 1,744,184 B / 1.66 MiB)
- **Astro**: `v7.5.3` (stock `npm install astro@latest`, default config, Node.js v22.23.5, 178 MiB `node_modules`)
- **Measured**: 2026-12-28
- **Reproduce**: run `bash bench/astro-vs-click.sh`

## Methodology

1. Identical 5-page responsive site (`/`, `/work/`, `/services/`, `/about/`, `/contact/`) with shared layout, identical stylesheet, and identical 3-card grid per page (`bench/astro-vs-click.sh`).
2. **Build times**: 5 alternating cold builds (deleting `dist/`, `.astro/`, `.click-cache/` between runs) and 5 alternating warm builds. Medians reported:
   - Click v0.7.1 cold: `152, 108, 95, 83, 84 ms` → median **95 ms**
   - Astro v7.5.3 cold: `2753, 1623, 1346, 1194, 1173 ms` → median **1,346 ms** (**14.2× faster** for Click)
   - Click v0.7.1 warm: `42, 33, 34, 33, 40 ms` → median **34 ms**
   - Astro v7.5.3 warm: `685, 639, 592, 979, 855 ms` → median **685 ms** (**20.1× faster** for Click)
3. **HTTP serving**: Stock `astro preview --host 127.0.0.1` vs `click serve --host 127.0.0.1`, measured with `click bench` using HTTP/1.1 keep-alive (`Accept-Encoding: br, gzip`) at 16 concurrency (5,000 requests) and 1 concurrency (1,000 requests):
   - 16 concurrent: Click **46,335 req/sec** (`p50=271 µs`, `p99=971 µs`) vs Astro **1,145 req/sec** (`p50=5,630 µs`, `p99=78,411 µs`) — **40.5× higher throughput**, **80.8× lower p99 latency**
   - 1 client: Click **25,956 req/sec** (`p50=30 µs`, `p99=174 µs`) vs Astro **1,522 req/sec** (`p50=230 µs`, `p99=2,275 µs`) — **17.1× higher throughput**, **7.7× lower p50**, **13.1× lower p99**
4. **Memory**: After the requests, `ps -o rss=` reported `243,744 KiB` (**238.0 MiB**) for `node` and `5,552 KiB` (**5.4 MiB**) for `click` (**43.9× less RAM**).
5. **Cross-platform verification (v0.6.0)**:
   - **Linux arm64**: 3-page `click build --strict` in **7 ms** (with Gzip precompression), verified natively on Debian 13 arm64.
   - **Linux x86_64**: 3-page `click build --strict` in **134 ms** (with Gzip precompression), verified on Debian 13 x86_64.
   - **Windows x86_64**: 3-page `click-windows-x86_64.exe build --strict` in **23 ms** (`14 ms` with `--target cloudflare`) using the built-in pure-Clack RFC 1952 Gzip encoder (zero external tools required).
6. **Real-world full-fidelity Lighthouse comparison**: Headless Chrome Lighthouse (`--only-categories=performance,accessibility,best-practices,seo`, Mobile & Desktop) comparing a live production Astro agency site against its full-fidelity `click port --capture-canvas` zero-JS build:
   - Mobile: Astro **42 / 100 / 100 / 100** (LCP 7.9 s, FCP 1.5 s, TBT 5,840 ms, SI 5.0 s, 496.5 KiB JS across 38 scripts, 857.7 KiB total) vs Click **99 / 100 / 100 / 100** (LCP 2.3 s, FCP 0.9 s, TBT 0 ms, SI 0.9 s, CLS 0, 0 B JS, 428.5 KiB total — 2.0× lighter)
   - Desktop: Astro **85 / 100 / 100 / 100** (LCP 1.0 s, FCP 0.7 s, TBT 240 ms, SI 2.3 s, 538.4 KiB JS across 45 scripts, 1,253.2 KiB total) vs Click **100 / 100 / 100 / 100** (LCP 0.5 s, FCP 0.2 s, TBT 0 ms, SI 0.3 s, CLS 0, 0 B JS, 392.8 KiB total — 3.2× lighter)
