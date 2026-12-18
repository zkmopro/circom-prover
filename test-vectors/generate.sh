#!/bin/sh
# Builds the snarkjs test vectors from circuits/. Test keys only: each powers of tau and zkey gets one
# local random contribution, so never use them outside tests.
#
# Usage: NODE_MODULES=/path/to/node_modules ./generate.sh
# NODE_MODULES holds snarkjs 0.8.1 and circomlib 2.0.5, and circom 2.2.3 is on PATH.
# multiplier2.wasm and multiplier2_final.zkey (BN254) are kept; everything else here is rebuilt.
set -eu
cd "$(dirname "$0")"
: "${NODE_MODULES:?set NODE_MODULES}"
B=$(mktemp -d)
trap 'rm -rf "$B"' EXIT
sj() { node "$NODE_MODULES/snarkjs/build/cli.cjs" "$@"; }
rnd() { head -c 64 /dev/urandom | od -An -tx1 | tr -d ' \n'; }

for curve in bn128 bls12381; do
    sj powersoftau new "$curve" 8 "$B/$curve.0.ptau"
    sj powersoftau contribute "$B/$curve.0.ptau" "$B/$curve.1.ptau" --name=test -e="$(rnd)"
    sj powersoftau prepare phase2 "$B/$curve.1.ptau" "$B/$curve.ptau"
done

vectors() {
    name=$1 circuit=$2 curve=$3 zkey=$4
    if [ "$name" != multiplier2 ]; then
        circom "circuits/$circuit.circom" -p "$curve" --r1cs --wasm -l "$NODE_MODULES" -o "$B"
        cp "$B/${circuit}_js/$circuit.wasm" "$name.wasm"
        sj groth16 setup "$B/$circuit.r1cs" "$B/$curve.ptau" "$B/$name.0.zkey"
        sj zkey contribute "$B/$name.0.zkey" "$zkey" --name=test -e="$(rnd)"
        sj zkey verify "$B/$circuit.r1cs" "$B/$curve.ptau" "$zkey"
    fi
    sj zkey export verificationkey "$zkey" "$name.vkey.json"
    sj wtns calculate "$name.wasm" "$name.input.json" "$B/$name.wtns"
    sj wtns export json "$B/$name.wtns" "$name.witness.json"
    sj groth16 prove "$zkey" "$B/$name.wtns" "$name.proof.json" "$name.public.json"
    sj groth16 verify "$name.vkey.json" "$name.public.json" "$name.proof.json"
}

vectors multiplier2 multiplier2 bn128 multiplier2_final.zkey
vectors multiplier2_bls multiplier2 bls12381 multiplier2_bls.zkey
vectors mux16 mux16 bn128 mux16.zkey
vectors mux16_bls mux16 bls12381 mux16_bls.zkey

# snarkjs's roots of unity, w[0..=s], for each curve's scalar field.
node - "$NODE_MODULES" > snarkjs_roots.json <<'JS'
const ffj = require(require("path").join(process.argv[2], "ffjavascript"));
(async () => {
    const roots = {};
    for (const name of ["bn128", "bls12381"]) {
        const curve = await ffj.getCurveFromName(name, true);
        const Fr = curve.Fr;
        roots[name] = Fr.w.slice(0, Fr.s + 1).map((w) => Fr.toObject(w).toString());
        await curve.terminate();
    }
    console.log(JSON.stringify(roots, null, 2));
})();
JS
