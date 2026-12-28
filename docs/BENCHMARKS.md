# Click Benchmarks

All comparisons run each framework stock on identical hardware and identical 5-page markup.

## Hardware & Versions

- **Machine**: Apple M5 Max (18 CPU cores), macOS
- **Click**: `v0.5.0` (compiled with `clack build --release --strip`, 1,501,616 B / 1.43 MiB standalone binary)
- **Astro**: `v7.5.3` (stock `npm install astro@latest`, default config, Node.js runtime, 176 MiB `node_modules`)
- **Measured**: 2026-12-28
- **Reproduce**: run `bash bench/astro-vs-click.sh`

## Methodology

1. Identical 5-page responsive site (`/`, `/work/`, `/services/`, `/about/`, `/contact/`) with shared layout, identical stylesheet, and identical 3-card grid per page (`bench/astro-vs-click.sh`).
2. **Build times**: 5 alternating cold builds (deleting `dist/`, `.astro/`, `.click-cache/` between runs) and 5 alternating warm builds. Medians reported:
   - Click v0.5.0 cold: `106, 68, 55, 57, 64 ms` → median **64 ms**
   - Astro v7.5.3 cold: `2302, 554, 562, 572, 556 ms` → median **562 ms** (**8.8× faster**)
   - Click v0.5.0 warm: `30, 30, 34, 30, 32 ms` → median **30 ms**
   - Astro v7.5.3 warm: `562, 588, 548, 566, 599 ms` → median **566 ms** (**18.9× faster**)
3. **HTTP serving**: Stock `astro preview --host 127.0.0.1` vs `click serve --host 127.0.0.1`, measured with `click bench` using HTTP/1.1 keep-alive (`Accept-Encoding: br, gzip`) at 16 concurrency (5,000 requests) and 1 concurrency (1,000 requests):
   - 16 concurrent: Click **54,666 req/sec** (`p50=257 µs`, `p99=695 µs`) vs Astro **7,844 req/sec** (`p50=1,812 µs`, `p99=4,762 µs`) — **7.0× higher throughput**, **6.9× lower p99 latency**
   - 1 client: Click **17,617 req/sec** (`p50=51 µs`, `p99=151 µs`) vs Astro **2,859 req/sec** (`p50=325 µs`, `p99=896 µs`) — **6.2× higher throughput**, **6.4× lower p50**, **5.9× lower p99**
4. **Memory**: `ps -o rss=` measured directly on the serving `node` (`249,216 KiB` = **243.4 MiB**) vs `click` (`5,472 KiB` = **5.3 MiB**) process after handling live HTTP requests (**45.5× less RAM**).
5. **Cross-platform verification (v0.5.0)**:
   - **Linux arm64**: 3-page `click build --strict` in **5 ms** (with Gzip precompression), verified natively on Debian arm64.
   - **Linux x86_64**: 3-page `click build --strict`, byte-identical Gzip verification, and `click bench -n 1000 -c 64` (**1,000 ok, 0 errors**).
   - **Windows x86_64**: 3-page `click.exe build --strict` in **22 ms** (`12 ms` with `--target cloudflare`) using the built-in pure-Clack RFC 1952 Gzip encoder (zero external tools required; verified byte-identical via `gzip -dc`).
6. **Real-world full-fidelity Lighthouse comparison**: Headless Chrome Lighthouse (`--only-categories=performance,accessibility,best-practices,seo`, Mobile & Desktop) comparing a live production Astro agency site against its full-fidelity `click port --capture-canvas` zero-JS build:
   - Mobile: Astro **42 / 100 / 100 / 100** (LCP 7.9 s, FCP 1.5 s, TBT 5,840 ms, SI 5.0 s, 496.5 KiB JS across 38 scripts, 857.7 KiB total) vs Click **99 / 100 / 100 / 100** (LCP 2.3 s, FCP 0.9 s, TBT 0 ms, SI 0.9 s, CLS 0, 0 B JS, 428.5 KiB total — 2.0× lighter)
   - Desktop: Astro **85 / 100 / 100 / 100** (LCP 1.0 s, FCP 0.7 s, TBT 240 ms, SI 2.3 s, 538.4 KiB JS across 45 scripts, 1,253.2 KiB total) vs Click **100 / 100 / 100 / 100** (LCP 0.5 s, FCP 0.2 s, TBT 0 ms, SI 0.3 s, CLS 0, 0 B JS, 392.8 KiB total — 3.2× lighter)
