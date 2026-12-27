# Click Benchmarks

All comparisons run each framework stock on identical hardware and identical 5-page markup.

## Hardware & Versions

- **Machine**: Apple M5 Max (18 CPU cores), macOS
- **Click**: `v0.2.0` (compiled with `clack build --release .`, 917,344 B / 896 KiB standalone binary)
- **Astro**: `v7.5.3` (stock `npm install astro@latest`, default config, Node.js runtime, 176 MiB `node_modules`)
- **Measured**: 2026-12-27
- **Reproduce**: run `bash bench/astro-vs-click.sh`

## Methodology

1. Identical 5-page responsive site (`/`, `/work/`, `/services/`, `/about/`, `/contact/`) with shared layout, identical stylesheet, and identical 3-card grid per page (`bench/astro-vs-click.sh`).
2. **Build times**: 5 alternating cold builds (deleting `dist/`, `.astro/`, `.click-cache/` between runs) and 5 alternating warm builds. Medians reported:
   - Click v0.2.0 cold: `78, 72, 62, 48, 50 ms` → median **62 ms**
   - Astro v7.5.3 cold: `3861, 1059, 739, 696, 1285 ms` → median **1,059 ms**
   - Click v0.2.0 warm: `41, 31, 32, 32, 35 ms` → median **32 ms**
   - Astro v7.5.3 warm: `884, 652, 693, 754, 623 ms` → median **693 ms**
3. **HTTP serving**: Stock `astro preview --host 127.0.0.1` vs `click serve --host 127.0.0.1`, measured with `click bench` using HTTP/1.1 keep-alive (`Accept-Encoding: br, gzip`) at 16 concurrency (5,000 requests) and 1 concurrency (1,000 requests):
   - 16 concurrent: Click **42,544 req/sec** (`p50=329 µs`, `p99=936 µs`) vs Astro **5,473 req/sec** (`p50=2,659 µs`, `p99=6,486 µs`)
   - 1 client: Click **15,010 req/sec** (`p50=59 µs`, `p99=184 µs`) vs Astro **2,132 req/sec** (`p50=441 µs`, `p99=1,281 µs`)
4. **Memory**: `ps -o rss=` measured directly on the serving `node` (`249,568 KiB` = **243.7 MiB**) vs `click` (`4,672 KiB` = **4.6 MiB**) process after handling live HTTP requests.
5. **Real-world full-fidelity Lighthouse comparison**: Headless Chrome Lighthouse (`--only-categories=performance,accessibility,best-practices,seo`, Mobile & Desktop) comparing a live 13-page production Astro agency site against its pixel-accurate `click port` zero-JS build:
   - Mobile: Astro **42 / 100 / 100 / 100** (LCP 7.9 s, FCP 1.5 s, TBT 5,840 ms, SI 5.0 s, 496.5 KiB JS across 38 scripts, 857.7 KiB total) vs Click **99 / 100 / 100 / 100** (LCP 2.1 s, FCP 1.0 s, TBT 70 ms, SI 1.0 s, 0 B JS, 330.5 KiB total; deployed live on Cloudflare Pages: **98 / 100 / 100 / 100**, LCP 2.3 s, TBT 60 ms, 326.0 KiB total)
   - Desktop: Astro **85 / 100 / 100 / 100** (LCP 1.0 s, FCP 0.7 s, TBT 240 ms, SI 2.3 s, 538.4 KiB JS across 45 scripts, 1,253.2 KiB total) vs Click **100 / 100 / 100 / 100** (LCP 0.4 s, FCP 0.3 s, TBT 0 ms, SI 0.3 s, 0 B JS, 286.4 KiB total; deployed live on Cloudflare Pages: **100 / 100 / 100 / 100**, LCP 0.4 s, TBT 0 ms, 281.9 KiB total)
