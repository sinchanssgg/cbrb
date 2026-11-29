#!/usr/bin/env bash
# Run one experiment on an existing, private Terraform-provisioned cluster.
set -euo pipefail
if [[ $# -lt 5 || $# -gt 6 ]]; then
    printf 'Usage: %s PAYLOAD OUTPUT T C READERS [cbrb|cbrb-h]\n' "$0" >&2
    exit 2
fi
payload=$(realpath "$1")
output=$(realpath "$2")
t=$3
c=$4
readers=$5
variant=${6:-cbrb-h}
[[ $t =~ ^[0-9]+$ && $c =~ ^[0-9]+$ && $readers =~ ^[0-9]+(,[0-9]+)*$ ]] ||
    { printf 'T, C and reader IDs must be integers.\n' >&2; exit 2; }

deploy=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$deploy/../.." && pwd)
for cmd in terraform gcloud jq python3 cargo; do
    command -v "$cmd" >/dev/null || { printf '%s is required.\n' "$cmd" >&2; exit 2; }
done
deployment=$(terraform -chdir="$deploy" output -json deployment)
project=$(jq -er '.project' <<< "$deployment")
zone=$(jq -er '.zone' <<< "$deployment")
mapfile -t names < <(jq -r '.nodes[].name' <<< "$deployment")
mapfile -t ips < <(jq -r '.nodes[].ip' <<< "$deployment")
n=${#names[@]}
if (( n < 2 )); then
    printf 'Terraform deployment has too few nodes.\n' >&2
    exit 2
fi
cloud=(--quiet --project "$project" --zone "$zone" --tunnel-through-iap)
cd "$repo"
cargo build --locked --release --bins
binaries=${CARGO_TARGET_DIR:-target}/release
local_run=$(mktemp -d)
remote_run="cbrb-run-$(basename "$local_run" | tr -cd '[:alnum:]')"
children=()
cleanup() {
    for pid in "${children[@]}"; do kill "$pid" 2>/dev/null || true; done
    rm -r -- "$local_run"
}
trap cleanup EXIT
"$binaries/controller" generate-tls --n "$n" --out-dir "$local_run/tls"
controller=${ips[0]}:18080
peers=()
for ip in "${ips[@]}"; do peers+=("$ip:19000"); done
python3 scripts/cluster_config.py --tls "$local_run/tls" --out "$local_run/config" \
    --controller "http://$controller" --clock utc --t "$t" --c "$c" --variant "$variant" \
    --payload "$payload" "${peers[@]}"
size=$(wc -c < "$payload")

for i in "${!names[@]}"; do
    vm=${names[i]}
    gcloud compute ssh "$vm" "${cloud[@]}" --command \
        "chronyc -n waitsync 30 0.001 0 1 && umask 077 && mkdir '$remote_run'"
    gcloud compute scp "${cloud[@]}" "$binaries/node" "$local_run/config/$i.json" "$vm:$remote_run/"
done
gcloud compute scp "${cloud[@]}" "$binaries/controller" "$local_run/tls/controller.key" "$local_run/tls/receipts.json" "${names[0]}:$remote_run/"
gcloud compute ssh "${names[0]}" "${cloud[@]}" --command \
    "cd '$remote_run' && chmod 700 controller && chmod 600 controller.key && timeout 230s ./controller serve --clock utc --bind '$controller' --n '$n' --t '$t' --c '$c' --message-len '$size' --readers '$readers' --signing-key controller.key --out metrics.json" &
children+=("$!")
for i in "${!names[@]}"; do
    gcloud compute ssh "${names[i]}" "${cloud[@]}" --command \
        "cd '$remote_run' && chmod 700 node && chmod 600 '$i.json' && ./node --config '$i.json'" &
    children+=("$!")
done
# The controller can finalize a partial report after a crashed node.
gcloud compute ssh "${names[0]}" "${cloud[@]}" --command \
    "timeout 225s sh -c 'until test -f $remote_run/metrics.json; do sleep 1; done'"
mkdir -p "$(dirname "$output")"
gcloud compute scp "${cloud[@]}" "${names[0]}:$remote_run/metrics.json" "$output"
printf 'Metrics: %s\n' "$output"
python3 scripts/check_byz.py s1 "$output"
for pid in "${children[@]:1}"; do wait "$pid"; done
