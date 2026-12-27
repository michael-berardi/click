# Click Benchmarks

All comparisons run each framework stock on identical hardware and identical markup.

## Hardware & Versions

- **Machine**: Apple M5 Max (18 CPU cores), macOS
- **Click**: `v0.2.0` (compiled with `clack build --release .`, 896 KiB standalone binary)
- **Astro**: `v5.18.2` (stock `npm install astro`, default config, Node.js runtime, 151 MiB `node_modules`)
- **Measured**: 2026-12-27
- **Reproduce**: run `sh bench/astro-vs-click.sh`

## Methodology

1. Identical 5-page responsive site (`/`, `/work/`, `/services/`, `/about/`, `/contact/`) with shared layout, global stylesheet, and static pages.
2. **Build times**: 5 alternating cold builds (deleting `dist/`, `.astro/`, `.click-cache/` between runs) and 5 alternating warm builds. Medians reported:
   - Click v0.2.0 cold: `54, 42, 52, 43, 44 ms` → median **44 ms**
   - Astro v5.18.2 cold: `1374, 799, 790, 780, 803 ms` → median **799 ms**
   - Click v0.2.0 warm: `22, 24, 23, 23, 23 ms` → median **23 ms**
   - Astro v5.18.2 warm: `811, 804, 876, 828, 786 ms` → median **811 ms**
3. **HTTP serving**: Stock `astro preview --host 127.0.0.1` vs `click serve --host 127.0.0.1`, measured with `click bench` using HTTP/1.1 keep-alive (`Accept-Encoding: br, gzip`) at 16 concurrency (5,000 requests) and 1 concurrency (1,000 requests):
   - 16 concurrent: Click **34,138 req/sec** (`p50=446 µs`, `p99=917 µs`) vs Astro **11,861 req/sec** (`p50=1,079 µs`, `p99=11,354 µs`)
   - 1 client: Click **30,441 req/sec** (`p50=27 µs`, `p99=108 µs`) vs Astro **7,310 req/sec** (`p50=116 µs`, `p99=354 µs`)
4. **Memory**: `ps -o rss=` measured directly on the serving `node` (`125,584 KiB` = **122.6 MiB**) vs `click` (`3,264 KiB` = **3.2 MiB**) process after handling live HTTP requests.
5. **Real-world full-fidelity Lighthouse comparison**: Headless Chrome Lighthouse (`--only-categories=performance,accessibility,best-practices,seo`, Mobile & Desktop) comparing a live 13-page production Astro agency site against its pixel-accurate `click port` zero-JS build:
   - Mobile: Astro **42 / 100 / 100 / 100** (LCP 7.9 s, FCP 1.5 s, TBT 5,840 ms, SI 5.0 s, 496.5 KiB JS across 38 scripts, 857.7 KiB total) vs Click **99 / 100 / 100 / 100** (LCP 2.1 s, FCP 1.0 s, TBT 70 ms, SI 1.0 s, 0 B JS, 330.5 KiB total)
   - Desktop: Astro **85 / 100 / 100 / 100** (LCP 1.0 s, FCP 0.7 s, TBT 240 ms, SI 2.3 s, 538.4 KiB JS across 45 scripts, 1,253.2 KiB total) vs Click **100 / 100 / 100 / 100** (LCP 0.4 s, FCP 0.3 s, TBT 0 ms, SI 0.3 s, 0 B JS, 286.4 KiB total)
