#!/bin/sh
set -eu
# Reproducible stock Astro vs stock Click benchmark harness.
CLICK_BIN="${CLICK_BIN:-$(command -v click || echo "$PWD/.clack-out/click")}"
WORK="$(mktemp -d)"
trap 'kill ${APID:-0} ${CPID:-0} 2>/dev/null || true; rm -rf "$WORK"' EXIT

mkdir -p "$WORK/astro/src/pages" "$WORK/astro/src/layouts"
printf '{"name":"astro-stock-bench","type":"module","dependencies":{"astro":"^5.16.0"}}\n' > "$WORK/astro/package.json"
(cd "$WORK/astro" && npm install --silent --no-audit --no-fund)

cat <<'INNER' > "$WORK/astro/src/layouts/BaseLayout.astro"
---
const { title, description } = Astro.props;
---
<!doctype html><html lang="en"><head><meta charset="utf-8" /><meta name="viewport" content="width=device-width,initial-scale=1" /><title>{title}</title><meta name="description" content={description} /></head><body><main id="main-content"><slot /></main></body></html>
<style is:global>body{margin:0;font-family:system-ui,sans-serif;background:#05080f;color:#eef6ff;padding:3rem}</style>
INNER

for p in index work services about contact; do
  printf -- '---\nimport BaseLayout from "../layouts/BaseLayout.astro";\n---\n<BaseLayout title="Bench %s" description="Benchmark page %s"><h1>Bench %s</h1><p>Stock Astro vs Stock Click.</p></BaseLayout>\n' "$p" "$p" "$p" > "$WORK/astro/src/pages/$p.astro"
done

"$CLICK_BIN" new "$WORK/click" >/dev/null
(cd "$WORK/astro" && npx astro build >/dev/null)
"$CLICK_BIN" build "$WORK/click" >/dev/null

(cd "$WORK/astro" && exec node ./node_modules/.bin/astro preview --host 127.0.0.1 --port 14510 >/dev/null 2>&1) &
APID=$!
"$CLICK_BIN" serve "$WORK/click" --host 127.0.0.1 --port 14511 >/dev/null 2>&1 &
CPID=$!
sleep 1.2

echo "=== Stock Astro preview ==="
"$CLICK_BIN" bench http://127.0.0.1:14510/ -n 5000 -c 16
echo "=== Stock Click serve ==="
"$CLICK_BIN" bench http://127.0.0.1:14511/ -n 5000 -c 16
