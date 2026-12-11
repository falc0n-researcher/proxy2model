#!/usr/bin/env bash
# Rebuild the published sample outputs from the bundled captures, offline and reproducibly:
#   docs/demo                the shop sample (roles user and admin, with the recorded osint sample)
#   docs/examples/juiceshop  the four-role Juice Shop capture
# Usage: scripts/build_examples.sh   (run it from anywhere; it uses the proxy2model on PATH, else this checkout)
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export PROXY2MODEL_OFFLINE=1
# a fixed date: the same captures give the same files
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$here" log -1 --format=%ct 2>/dev/null || echo 0)}"

run() {
  if command -v proxy2model >/dev/null 2>&1; then proxy2model "$@"
  else PYTHONPATH="$here/src${PYTHONPATH:+:$PYTHONPATH}" python3 -m proxy2model "$@"
  fi
}

mkdir -p "$tmp/out/shop"
cp "$here/samples/osint-sample.json" "$tmp/out/shop/osint.json"
run "$here/samples/burp-history-sample.xml" -w shop --role user --out "$tmp/out" >/dev/null
run "$here/samples/burp-history-admin-sample.xml" -w shop --role admin --out "$tmp/out" >/dev/null
for f in model.json context.json report.html; do cp "$tmp/out/shop/$f" "$here/docs/demo/$f"; done
cp "$tmp/out/shop/exports/graph.json" "$here/docs/demo/graph.json"

for r in anon user accountant admin; do
  run "$here/samples/juiceshop-$r.xml" -w juiceshop --role "$r" --out "$tmp/out" >/dev/null
done
for f in context.json openapi.json report.html; do cp "$tmp/out/juiceshop/$f" "$here/docs/examples/juiceshop/$f"; done
cp "$tmp/out/juiceshop/exports/graph.json" "$here/docs/examples/juiceshop/graph.json"

echo "rebuilt docs/demo and docs/examples/juiceshop with $(run --version)"
