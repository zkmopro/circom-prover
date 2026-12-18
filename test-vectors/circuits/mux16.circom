pragma circom 2.1.4;

include "circomlib/circuits/multiplexer.circom";

// Gives a domain of 64; snarkjs and Arkworks roots of unity on BLS12-381 differ from domain 8 up.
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
