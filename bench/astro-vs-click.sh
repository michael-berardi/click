#!/usr/bin/env bash
# Stock Astro (latest) vs Stock Click benchmark harness on identical 5-page markup.
# Usage: sh bench/astro-vs-click.sh [path-to-click-bin]
set -euo pipefail

CLICK_BIN="${1:-${CLICK_BIN:-$(command -v click || echo ./.clack-out/click)}}"
WORK="$(mktemp -d)"
trap 'kill ${APID:-} ${CPID:-} 2>/dev/null || true; rm -rf "$WORK"' EXIT

# 1. Identical 5-page stock Click project
mkdir -p "$WORK/click/src/pages" "$WORK/click/src/layouts" "$WORK/click/src/styles" "$WORK/click/public"
cat <<'TOML' > "$WORK/click/click.toml"
name = "Bench Site"
site_url = "http://127.0.0.1:14511"
default_lang = "en"
TOML
cat <<'CSS' > "$WORK/click/src/styles/site.css"
body{margin:0;font-family:system-ui,-apple-system,sans-serif;background:#0b1018;color:#f4f7fb;line-height:1.6}
header,footer{max-width:72rem;margin:0 auto;padding:1.25rem 1.5rem;display:flex;gap:1.5rem;align-items:center}
main{max-width:72rem;margin:0 auto;padding:3rem 1.5rem}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(16rem,1fr));gap:1.25rem;margin-top:1.5rem}
.card{padding:1.25rem;border:1px solid #233044;border-radius:.75rem;background:#111926}
a{color:#58b8ff;text-decoration:none}
CSS
cat <<'LAY' > "$WORK/click/src/layouts/Base.click"
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{title}</title>
  <meta name="description" content="{description}">
</head>
<body>
  <header><a href="/">Home</a><a href="/work/">Work</a><a href="/services/">Services</a><a href="/about/">About</a><a href="/contact/">Contact</a></header>
  <slot />
  <footer><p>Benchmark fixture</p></footer>
</body>
</html>
LAY
for p in index work services about contact; do
  title="$(printf '%s' "$p" | awk '{print toupper(substr($0,1,1)) substr($0,2)}')"
  cat <<PAGE > "$WORK/click/src/pages/${p}.click"
---
layout = "Base"
title = "${title} | Bench"
description = "Identical benchmark page for ${p}"
---
<main id="main-content">
  <h1>${title}</h1>
  <p>Identical static markup for apples-to-apples stock benchmarking.</p>
  <div class="grid">
    <article class="card"><h2>Card 1</h2><p>Static content block one.</p></article>
    <article class="card"><h2>Card 2</h2><p>Static content block two.</p></article>
    <article class="card"><h2>Card 3</h2><p>Static content block three.</p></article>
  </div>
</main>
PAGE
done

# 2. Identical 5-page stock Astro (latest) project
mkdir -p "$WORK/astro/src/pages" "$WORK/astro/src/layouts" "$WORK/astro/public"
cat <<'PKG' > "$WORK/astro/package.json"
{"name":"astro-stock-bench","type":"module","dependencies":{"astro":"latest"}}
PKG
cat <<'CFG' > "$WORK/astro/astro.config.mjs"
import { defineConfig } from "astro/config";
export default defineConfig({});
CFG
cat <<'LAY' > "$WORK/astro/src/layouts/Base.astro"
---
const { title = "Bench", description = "Identical benchmark page" } = Astro.props;
---
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{title}</title>
  <meta name="description" content={description} />
  <style is:global>
    body{margin:0;font-family:system-ui,-apple-system,sans-serif;background:#0b1018;color:#f4f7fb;line-height:1.6}
    header,footer{max-width:72rem;margin:0 auto;padding:1.25rem 1.5rem;display:flex;gap:1.5rem;align-items:center}
    main{max-width:72rem;margin:0 auto;padding:3rem 1.5rem}
    .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(16rem,1fr));gap:1.25rem;margin-top:1.5rem}
    .card{padding:1.25rem;border:1px solid #233044;border-radius:.75rem;background:#111926}
    a{color:#58b8ff;text-decoration:none}
  </style>
</head>
<body>
  <header><a href="/">Home</a><a href="/work/">Work</a><a href="/services/">Services</a><a href="/about/">About</a><a href="/contact/">Contact</a></header>
  <slot />
  <footer><p>Benchmark fixture</p></footer>
</body>
</html>
LAY
for p in index work services about contact; do
  title="$(printf '%s' "$p" | awk '{print toupper(substr($0,1,1)) substr($0,2)}')"
  cat <<PAGE > "$WORK/astro/src/pages/${p}.astro"
---
import Base from "../layouts/Base.astro";
---
<Base title="${title} | Bench" description="Identical benchmark page for ${p}">
  <main id="main-content">
    <h1>${title}</h1>
    <p>Identical static markup for apples-to-apples stock benchmarking.</p>
    <div class="grid">
      <article class="card"><h2>Card 1</h2><p>Static content block one.</p></article>
      <article class="card"><h2>Card 2</h2><p>Static content block two.</p></article>
      <article class="card"><h2>Card 3</h2><p>Static content block three.</p></article>
    </div>
  </main>
</Base>
PAGE
done

(cd "$WORK/astro" && npm install --silent --no-audit --no-fund >/dev/null 2>&1)
ASTRO_VER="$(node -p "require('$WORK/astro/node_modules/astro/package.json').version")"
CLICK_VER="$("$CLICK_BIN" --version)"
echo "=== VERSIONS & FOOTPRINT ==="
echo "Click: $CLICK_VER ($(wc -c < "$CLICK_BIN" | tr -d ' ') B)"
echo "Astro: v$ASTRO_VER ($(du -sm "$WORK/astro/node_modules" | awk '{print $1}') MiB node_modules)"

now_ms() { python3 -c 'import time; print(int(time.perf_counter()*1000))'; }

echo "=== 5 ALTERNATING COLD BUILDS (ms) ==="
CC=(); AC=()
for _ in 1 2 3 4 5; do
  rm -rf "$WORK/click/dist" "$WORK/click/.click-cache"
  t0=$(now_ms); "$CLICK_BIN" build "$WORK/click" >/dev/null; t1=$(now_ms)
  CC+=($((t1 - t0)))
  rm -rf "$WORK/astro/dist" "$WORK/astro/.astro"
  t0=$(now_ms); (cd "$WORK/astro" && node ./node_modules/.bin/astro build >/dev/null 2>&1); t1=$(now_ms)
  AC+=($((t1 - t0)))
done
echo "Click cold: ${CC[*]}"
echo "Astro cold: ${AC[*]}"

echo "=== 5 ALTERNATING WARM BUILDS (ms) ==="
CW=(); AW=()
for _ in 1 2 3 4 5; do
  t0=$(now_ms); "$CLICK_BIN" build "$WORK/click" >/dev/null; t1=$(now_ms)
  CW+=($((t1 - t0)))
  t0=$(now_ms); (cd "$WORK/astro" && node ./node_modules/.bin/astro build >/dev/null 2>&1); t1=$(now_ms)
  AW+=($((t1 - t0)))
done
echo "Click warm: ${CW[*]}"
echo "Astro warm: ${AW[*]}"

(cd "$WORK/astro" && exec node ./node_modules/.bin/astro preview --host 127.0.0.1 --port 14510 >/dev/null 2>&1) &
APID=$!
"$CLICK_BIN" serve "$WORK/click" --host 127.0.0.1 --port 14511 >/dev/null 2>&1 &
CPID=$!
for _ in $(seq 1 40); do curl -sS http://127.0.0.1:14510/ >/dev/null 2>&1 && curl -sS http://127.0.0.1:14511/ >/dev/null 2>&1 && break; sleep 0.25; done

echo "=== Stock Astro preview (16 concurrent, 5000 reqs) ==="
"$CLICK_BIN" bench http://127.0.0.1:14510/ -n 5000 -c 16
echo "=== Stock Click serve (16 concurrent, 5000 reqs) ==="
"$CLICK_BIN" bench http://127.0.0.1:14511/ -n 5000 -c 16
echo "=== Stock Astro preview (1 client, 1000 reqs) ==="
"$CLICK_BIN" bench http://127.0.0.1:14510/ -n 1000 -c 1
echo "=== Stock Click serve (1 client, 1000 reqs) ==="
"$CLICK_BIN" bench http://127.0.0.1:14511/ -n 1000 -c 1

echo "=== SERVER RSS (KiB) ==="
echo "Astro RSS KiB: $(ps -o rss= -p "$APID")"
echo "Click RSS KiB: $(ps -o rss= -p "$CPID")"
