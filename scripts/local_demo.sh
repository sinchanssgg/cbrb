#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

variant=${1:-cbrb-h}
output=${2:-data/local-${variant}.json}
mkdir -p "$(dirname "$output")"
output=$(realpath "$output")
work=$(mktemp -d)
children=()
cleanup() {
    for pid in "${children[@]}"; do kill "$pid" 2>/dev/null || true; done
    for pid in "${children[@]}"; do wait "$pid" 2>/dev/null || true; done
    rm -r -- "$work"
}
trap cleanup EXIT

cargo build --locked --release --bins
binaries=${CARGO_TARGET_DIR:-target}/release
"$binaries/controller" generate-tls --n 7 --out-dir "$work/tls"
printf 'CBRB local demo' > "$work/payload"
mapfile -t addresses < <(python3 - <<'PY'
import socket
sockets = [socket.socket() for _ in range(8)]
for sock in sockets:
    sock.bind(("127.0.0.1", 0))
    print(f"127.0.0.1:{sock.getsockname()[1]}")
PY
)
controller=${addresses[7]}
python3 scripts/cluster_config.py --tls "$work/tls" --out "$work/config" \
    --controller "http://$controller" --t 2 --c 1 --variant "$variant" \
    --payload "$work/payload" --timeout-ms 15000 "${addresses[@]:0:7}"
"$binaries/controller" serve --n 7 --t 2 --c 1 --message-len 15 \
    --bind "$controller" --readers 3,4 --auth-delay-ms 0 --run-timeout-ms 15000 \
    --signing-key "$work/tls/controller.key" --out "$work/run.json" &
children+=("$!")
for i in {0..6}; do
    "$binaries/node" --config "$work/config/$i.json" &
    children+=("$!")
done
deadline=$((SECONDS + 36))
until [[ -f "$work/run.json" ]]; do
    if (( SECONDS >= deadline )) || ! kill -0 "${children[0]}" 2>/dev/null; then
        printf 'Controller did not write a report.\n' >&2
        exit 1
    fi
    sleep 0.1
done
cp "$work/run.json" "$output"
printf 'Metrics: %s\n' "$output"
python3 scripts/check_byz.py s1 "$output"
for pid in "${children[@]:1}"; do wait "$pid"; done
