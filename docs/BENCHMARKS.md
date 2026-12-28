# Click Benchmarks

All comparisons run each framework stock on identical hardware and identical 5-page markup.

## Hardware & Versions

- **Machine**: Apple M5 Max (18 CPU cores), macOS
- **Click**: `v0.4.0` (compiled with `clack build --release .`, 1,343,712 B / 1.28 MiB standalone binary)
- **Astro**: `v7.5.3` (stock `npm install astro@latest`, default config, Node.js runtime, 176 MiB `node_modules`)
- **Measured**: 2026-12-28
- **Reproduce**: run `bash bench/astro-vs-click.sh`

## Methodology

1. Identical 5-page responsive site (`/`, `/work/`, `/services/`, `/about/`, `/contact/`) with shared layout, identical stylesheet, and identical 3-card grid per page (`bench/astro-vs-click.sh`).
2. **Build times**: 5 alternating cold builds (deleting `dist/`, `.astro/`, `.click-cache/` between runs) and 5 alternating warm builds. Medians reported:
   - Click v0.4.0 cold: `66, 63, 59, 57, 69 ms` → median **63 ms**
   - Astro v7.5.3 cold: `2321, 623, 682, 634, 643 ms` → median **643 ms** (**10.2× faster**)
   - Click v0.4.0 warm: `33, 33, 33, 34, 29 ms` → median **33 ms**
   - Astro v7.5.3 warm: `679, 681, 599, 578, 545 ms` → median **599 ms** (**18.2× faster**)
3. **HTTP serving**: Stock `astro preview --host 127.0.0.1` vs `click serve --host 127.0.0.1`, measured with `click bench` using HTTP/1.1 keep-alive (`Accept-Encoding: br, gzip`) at 16 concurrency (5,000 requests) and 1 concurrency (1,000 requests):
   - 16 concurrent: Click **46,327 req/sec** (`p50=314 µs`, `p99=673 µs`) vs Astro **8,308 req/sec** (`p50=1,720 µs`, `p99=4,618 µs`) — **5.6× higher throughput**, **6.9× lower p99 latency**
   - 1 client: Click **28,980 req/sec** (`p50=28 µs`, `p99=107 µs`) vs Astro **3,911 req/sec** (`p50=214 µs`, `p99=655 µs`) — **7.6× lower p50**, **6.1× lower p99**
4. **Memory**: `ps -o rss=` measured directly on the serving `node` (`247,952 KiB` = **242.1 MiB**) vs `click` (`4,848 KiB` = **4.7 MiB**) process after handling live HTTP requests (**51.1× less RAM**).
5. **Real-world full-fidelity Lighthouse comparison**: Headless Chrome Lighthouse (`--only-categories=performance,accessibility,best-practices,seo`, Mobile & Desktop) comparing a live production Astro agency site against its full-fidelity `click port --capture-canvas` zero-JS build:
   - Mobile: Astro **42 / 100 / 100 / 100** (LCP 7.9 s, FCP 1.5 s, TBT 5,840 ms, SI 5.0 s, 496.5 KiB JS across 38 scripts, 857.7 KiB total) vs Click **99 / 100 / 100 / 100** (LCP 2.3 s, FCP 0.9 s, TBT 0 ms, SI 0.9 s, CLS 0, 0 B JS, 428.5 KiB total — 2.0× lighter)
   - Desktop: Astro **85 / 100 / 100 / 100** (LCP 1.0 s, FCP 0.7 s, TBT 240 ms, SI 2.3 s, 538.4 KiB JS across 45 scripts, 1,253.2 KiB total) vs Click **100 / 100 / 100 / 100** (LCP 0.5 s, FCP 0.2 s, TBT 0 ms, SI 0.3 s, CLS 0, 0 B JS, 392.8 KiB total — 3.2× lighter)
