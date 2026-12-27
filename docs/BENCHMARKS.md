# Click Benchmarks

All comparisons run each framework stock on identical hardware and identical markup.

## Hardware & Versions

- **Machine**: Apple M5 Max (18 CPU cores), macOS
- **Click**: `v0.1.0` (compiled with `clack build --release .`, 623 KiB binary)
- **Astro**: `v5.18.2` (stock `npm install astro`, default config, Node.js runtime, 151 MiB `node_modules`)
- **Reproduce**: run `sh bench/astro-vs-click.sh`

## Methodology

1. Identical 5-page responsive site (`/`, `/work/`, `/services/`, `/about/`, `/contact/`) with shared layout, global stylesheet, and data-driven card grid.
2. **Build times**: 5 alternating cold builds (deleting `dist/`, `.astro/`, `.click-cache/` between runs) and 5 alternating warm builds. Medians reported.
3. **HTTP serving**: Stock `astro preview --host 127.0.0.1` vs `click serve --host 127.0.0.1`, measured with `click bench` using HTTP/1.1 keep-alive (`Accept-Encoding: br, gzip`) at 16 concurrency (5,000 requests) and 1 concurrency (1,000 requests).
4. **Memory**: `ps -o rss=` measured on the active serving process (`node` vs `click`) after handling requests.
5. **Real-world Lighthouse comparison**: Headless Chrome Lighthouse (`--only-categories=performance,accessibility,best-practices,seo`, Mobile & Desktop) comparing a multi-section production Astro site against its zero-JS Click port.
