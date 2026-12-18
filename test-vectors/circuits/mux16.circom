pragma circom 2.1.4;

include "circomlib/circuits/multiplexer.circom";

// Large enough for a domain of 64, where snarkjs and Arkworks roots of unity differ on BLS12-381.
template Mux16() {
    signal input in[16];
    signal input sel;
    signal output out;

    component mux = Multiplexer(1, 16);
    for (var i = 0; i < 16; i++) {
        mux.inp[i][0] <== in[i];
    }
    mux.sel <== sel;
    out <== mux.out[0];
}

component main { public [ sel ] } = Mux16();
