#!/bin/sh
# Checks that snarkjs accepts proofs written by the Rust tests, named <name>.<backend>.proof.json
# with a matching <name>.<backend>.public.json.
#
# Usage: NODE_MODULES=/path/to/node_modules ./verify_with_snarkjs.sh <proof dir>
set -eu
: "${NODE_MODULES:?set NODE_MODULES}"
vectors=$(cd "$(dirname "$0")" && pwd)
count=0
for proof in "$1"/*.proof.json; do
    base=${proof%.proof.json}
    name=$(basename "$base")
    name=${name%%.*}
    if node "$NODE_MODULES/snarkjs/build/cli.cjs" groth16 verify "$vectors/$name.vkey.json" "$base.public.json" "$proof" | grep -q 'OK!'; then
        echo "OK $(basename "$base")"
        count=$((count + 1))
    else
        echo "FAIL $(basename "$base")"
        exit 1
    fi
done
[ "$count" -gt 0 ] || { echo "no proofs in $1"; exit 1; }
