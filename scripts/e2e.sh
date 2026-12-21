#!/usr/bin/env bash
# Uji end-to-end lokal: 2 upstream demo + 1 upstream mati + gateway + klien uji.
set -uo pipefail
cd "$(dirname "$0")/.."
cargo build --quiet --bins --examples || exit 1

export MMG_AUTH_TOKEN="gateway-token-$(head -c12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
export IRIS_TOKEN="iris-secret-token"
export MMG_TEST_SECRET="sb-secret-value"
URL="http://127.0.0.1:9100/mcp"
PIDS=()
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done; wait 2>/dev/null; }
trap cleanup EXIT

target/debug/examples/demo_upstream --name iris --http 127.0.0.1:9101 --token-env IRIS_TOKEN 2>/tmp/iris.log & PIDS+=($!)
MMG_CONFIG=tests/e2e.toml RUST_LOG=info target/debug/multi-mcp-gateway >/tmp/gateway.log 2>&1 & PIDS+=($!)

for i in $(seq 1 40); do
  curl -fs http://127.0.0.1:9100/healthz >/dev/null 2>&1 && break; sleep 0.25
done
# tunggu sb & iris tersambung (dead memang tidak)
for i in $(seq 1 40); do
  curl -fs http://127.0.0.1:9100/healthz | grep -q '"upstreams_connected":2' && break; sleep 0.25
done
echo "healthz: $(curl -fs http://127.0.0.1:9100/healthz)"

rc=0
for mode in initialize auto; do
  target/debug/examples/smoke_client "$URL" "$MMG_AUTH_TOKEN" "$mode" || rc=1
done

echo "---- cek kebocoran secret di log gateway ----"
if grep -E "iris-secret-token|sb-secret-value|$MMG_AUTH_TOKEN" /tmp/gateway.log; then
  echo "FAIL: secret ditemukan di log"; rc=1
else
  echo "PASS: tidak ada secret di log gateway"
fi
exit $rc
