#!/usr/bin/env bash
# The open verifier's single-file browser build (A6 §2.3): the WebAssembly binary and Go's wasm_exec.js inlined into one
# HTML page, runnable from a local file. Reproducible: -trimpath, no build id, the build stamped from the commit; two
# builds of one commit with one root give one SHA-256, which this prints.
#
#   wasm/build.sh [--trust-root <file>] [--out <file>]
#
# With --trust-root the root is pinned in the page and its mirrors are the page's connect-src; without one the page asks
# for the root file and connect-src is Hedera's public mirrors. A pinned root is held to A2 §10.1's rule first.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root="" out="$here/../dist/carboni-verify.html"
while [ $# -gt 0 ]; do
  case "$1" in
    --trust-root) root=$2; shift 2 ;;
    --out) out=$2; shift 2 ;;
    *) echo "usage: build.sh [--trust-root <file>] [--out <file>]" >&2; exit 1 ;;
  esac
done
build=$(git -C "$here" rev-parse HEAD 2>/dev/null || echo unstamped)
git -C "$here" diff --quiet HEAD -- . 2>/dev/null || build="${build}-dirty"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
( cd "$here/.." && GOOS=js GOARCH=wasm CGO_ENABLED=0 go build -trimpath -buildvcs=false \
    -ldflags "-s -w -buildid= -X main.Build=$build" -o "$tmp/verify.wasm" ./wasm )
exec_js="$(go env GOROOT)/lib/wasm/wasm_exec.js"
[ -f "$exec_js" ] || exec_js="$(go env GOROOT)/misc/wasm/wasm_exec.js"
mkdir -p "$(dirname "$out")"
ROOT_FILE="$root" BUILD="$build" EXEC_JS="$exec_js" WASM="$tmp/verify.wasm" PAGE="$here/page.html" OUT="$out" \
python3 - <<'PY'
import base64, json, os, sys
page = open(os.environ["PAGE"]).read()
root = "null"
connect = "https://testnet.mirrornode.hedera.com https://mainnet-public.mirrornode.hedera.com https://previewnet.mirrornode.hedera.com"
if os.environ["ROOT_FILE"]:
    r = json.load(open(os.environ["ROOT_FILE"]))
    if r.get("network") == "mock":
        sys.exit("build.sh: TRUST_ROOT_MOCK: a mock root names no mirror a page could read")
    for m in r.get("mirrors", []):
        if not m.startswith("https://") or "@" in m or "?" in m or "#" in m:
            sys.exit("build.sh: the root's mirror %r is not a public https base URL (A2 §10.1)" % m.split("@")[-1])
    connect = " ".join(m.rstrip("/") for m in r["mirrors"])
    root = json.dumps(r, sort_keys=True, separators=(",", ":"))
page = (page.replace("{{CONNECT}}", connect).replace("{{BUILD}}", os.environ["BUILD"]).replace("{{ROOT}}", root)
        .replace("{{WASM_EXEC}}", open(os.environ["EXEC_JS"]).read())
        .replace("{{WASM_B64}}", base64.b64encode(open(os.environ["WASM"], "rb").read()).decode()))
open(os.environ["OUT"], "w").write(page)
PY
shasum -a 256 "$out" | awk -v b="$build" '{print "carboni-verify.html sha256:" $1 "  build " b}'
