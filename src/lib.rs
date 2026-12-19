#[cfg(not(any(feature = "arkworks", feature = "rapidsnark")))]
compile_error!("enable at least one proof backend: the `arkworks` or `rapidsnark` feature");

pub mod prover;
pub mod witness;

use anyhow::Result;
use prover::{CircomProof, ProofLib};

#[cfg(feature = "rapidsnark")]
pub use prover::rapidsnark;

#[cfg(feature = "rustwitness")]
pub use rust_witness::*;
use witness::WitnessFn;
#[cfg(feature = "witnesscalc")]
pub use witnesscalc_adapter;

#[cfg(feature = "circom-witnesscalc")]
#[doc(hidden)]
pub mod __macro_deps {
    pub use anyhow;
    pub use circom_witnesscalc;
    pub use once_cell;
    pub use once_cell::sync::Lazy;
    pub use paste;
}

#[derive(Debug, Clone)]
pub struct CircomProver {}

impl CircomProver {
    pub fn prove(
        proof_lib: ProofLib,
        wit_fn: WitnessFn,
        json_input_str: String,
        zkey_path: String,
    ) -> Result<CircomProof> {
        let wit_thread = witness::spawn_witness(wit_fn, json_input_str)?;
        prover::prove_with(proof_lib, &zkey_path, || {
            wit_thread
                .join()
                .map_err(|_| anyhow::anyhow!("witness thread panicked"))?
        })
    }

    pub fn verify(proof_lib: ProofLib, proof: CircomProof, zkey_path: String) -> Result<bool> {
        prover::verify(proof_lib, zkey_path, proof)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const ZKEY_PATH: &str = "./test-vectors/multiplier2_final.zkey";

    fn generate_proof(witness_fn: WitnessFn, proof_lib: ProofLib) -> CircomProof {
        let inputs = HashMap::from([
            ("a".to_string(), vec!["1".to_string()]),
            ("b".to_string(), vec!["2".to_string()]),
        ]);
        let input_str = serde_json::to_string(&inputs).unwrap();
        CircomProver::prove(proof_lib, witness_fn, input_str, ZKEY_PATH.to_string()).unwrap()
    }

    fn verify_proof(proof: CircomProof, proof_lib: ProofLib) -> bool {
        CircomProver::verify(proof_lib, proof, ZKEY_PATH.to_string()).unwrap()
    }

    #[cfg(all(feature = "rustwitness", feature = "arkworks"))]
    #[test]
    fn test_rustwitness_arkworks_prove_and_verify() {
        rust_witness::witness!(multiplier2);
        let proof = generate_proof(
            WitnessFn::RustWitness(multiplier2_witness),
            ProofLib::Arkworks,
        );
        assert!(verify_proof(proof, ProofLib::Arkworks));
    }

    #[cfg(all(feature = "rustwitness", feature = "arkworks"))]
    #[test]
    fn test_rustwitness_arkworks_bls12_381_prove_and_verify() {
        rust_witness::witness!(multiplier2bls);
        let inputs = HashMap::from([
            ("a".to_string(), vec!["1".to_string()]),
            ("b".to_string(), vec!["2".to_string()]),
        ]);
        let zkey_path = "./test-vectors/multiplier2_bls.zkey";
        let input_str = serde_json::to_string(&inputs).unwrap();
        let proof_lib = ProofLib::Arkworks;
        let witness_fn = WitnessFn::RustWitness(multiplier2bls_witness);
        let proof =
            CircomProver::prove(proof_lib, witness_fn, input_str, zkey_path.to_string()).unwrap();
        let valid = CircomProver::verify(proof_lib, proof, zkey_path.to_string()).unwrap();
        assert!(valid);
    }

    #[cfg(all(feature = "witnesscalc", feature = "arkworks"))]
    #[test]
    fn test_witnesscalc_arkworks_prove_and_verify() {
        witnesscalc_adapter::witness!(multiplier2);
        let proof = generate_proof(
            WitnessFn::WitnessCalc(multiplier2_witness),
            ProofLib::Arkworks,
        );
        assert!(verify_proof(proof, ProofLib::Arkworks));
    }

    #[cfg(all(feature = "circom-witnesscalc", feature = "arkworks"))]
    #[test]
    fn test_circom_witnesscalc_arkworks_prove_and_verify() {
        graph!(multiplier2, "../test-vectors/multiplier2.bin");
        let proof = generate_proof(
            WitnessFn::CircomWitnessCalc(multiplier2_witness),
            ProofLib::Arkworks,
        );
        assert!(verify_proof(proof, ProofLib::Arkworks));
    }

    #[cfg(all(feature = "rustwitness", feature = "rapidsnark"))]
    #[test]
    fn test_rustwitness_rapidsnark_prove_and_verify() {
        rust_witness::witness!(multiplier2);

        let proof = generate_proof(
            WitnessFn::RustWitness(multiplier2_witness),
            ProofLib::Rapidsnark,
        );
        assert!(verify_proof(proof, ProofLib::Rapidsnark));
    }

    #[cfg(all(feature = "rustwitness", feature = "arkworks", feature = "rapidsnark"))]
    mod vectors {
        use super::*;
        use crate::prover::ark_circom::{read_proving_key, zkey_curve, Curve};
        use crate::prover::PublicInputs;
        use ark_ec::AffineRepr;
        use std::fs::File;
        use std::io::BufReader;

        rust_witness::witness!(multiplier2);
        rust_witness::witness!(multiplier2bls);
        rust_witness::witness!(mux16);
        rust_witness::witness!(mux16bls);

        const LIBS: [(ProofLib, &str); 2] = [
            (ProofLib::Arkworks, "arkworks"),
            (ProofLib::Rapidsnark, "rapidsnark"),
        ];

        fn vectors() -> [(&'static str, &'static str, WitnessFn); 4] {
            [
                (
                    "multiplier2",
                    "multiplier2_final",
                    WitnessFn::RustWitness(multiplier2_witness),
                ),
                (
                    "multiplier2_bls",
                    "multiplier2_bls",
                    WitnessFn::RustWitness(multiplier2bls_witness),
                ),
                ("mux16", "mux16", WitnessFn::RustWitness(mux16_witness)),
                (
                    "mux16_bls",
                    "mux16_bls",
                    WitnessFn::RustWitness(mux16bls_witness),
                ),
            ]
        }

        fn path(file: &str) -> String {
            format!("./test-vectors/{file}")
        }

        fn prove_vector(name: &str, zkey: &str, wit: WitnessFn, lib: ProofLib) -> CircomProof {
            let input = std::fs::read_to_string(path(&format!("{name}.input.json"))).unwrap();
            CircomProver::prove(lib, wit, input, path(&format!("{zkey}.zkey"))).unwrap()
        }

        fn expected_public(name: &str) -> PublicInputs {
            let text = std::fs::read_to_string(path(&format!("{name}.public.json"))).unwrap();
            let strings: Vec<String> = serde_json::from_str(&text).unwrap();
            PublicInputs::parse_decimal(&strings).unwrap()
        }

        #[test]
        fn all_vectors_prove_and_cross_verify() {
            for (name, zkey, wit) in vectors() {
                for (prove_lib, prove_label) in LIBS {
                    let proof = prove_vector(name, zkey, wit, prove_lib);
                    assert_eq!(
                        proof.pub_inputs,
                        expected_public(name),
                        "{name} {prove_label}"
                    );
                    for (verify_lib, verify_label) in LIBS {
                        let valid = CircomProver::verify(
                            verify_lib,
                            proof.clone(),
                            path(&format!("{zkey}.zkey")),
                        )
                        .unwrap();
                        assert!(
                            valid,
                            "{name}: {prove_label} proof, {verify_label} verifier"
                        );
                    }
                }
            }
        }

        #[test]
        #[ignore = "writes proofs for test-vectors/verify_with_snarkjs.sh"]
        fn export_proofs_for_snarkjs() {
            let dir = std::env::var("SNARKJS_PROOF_DIR").expect("set SNARKJS_PROOF_DIR");
            std::fs::create_dir_all(&dir).unwrap();
            for (name, zkey, wit) in vectors() {
                for (lib, label) in LIBS {
                    let proof = prove_vector(name, zkey, wit, lib);
                    let public: Vec<String> = proof.pub_inputs.into();
                    let base = format!("{dir}/{name}.{label}");
                    std::fs::write(format!("{base}.proof.json"), proof.proof.to_snarkjs_json())
                        .unwrap();
                    std::fs::write(
                        format!("{base}.public.json"),
                        serde_json::to_string(&public).unwrap(),
                    )
                    .unwrap();
                }
            }
        }

        #[test]
        fn zkeys_have_non_identity_h_points() {
            for (_, zkey, _) in vectors() {
                let file = path(&format!("{zkey}.zkey"));
                let mut reader = BufReader::new(File::open(&file).unwrap());
                let identity_count = match zkey_curve(&file).unwrap() {
                    Curve::Bn254 => {
                        let pk = read_proving_key::<_, ark_bn254::Bn254>(&mut reader).unwrap();
                        pk.h_query.iter().filter(|p| p.is_zero()).count()
                    }
                    Curve::Bls12_381 => {
                        let pk =
                            read_proving_key::<_, ark_bls12_381::Bls12_381>(&mut reader).unwrap();
                        pk.h_query.iter().filter(|p| p.is_zero()).count()
                    }
                };
                assert_eq!(identity_count, 0, "{zkey}");
            }
        }

        fn prove_rust_witness(input: &str) -> Result<CircomProof> {
            CircomProver::prove(
                ProofLib::Arkworks,
                WitnessFn::RustWitness(multiplier2_witness),
                input.to_string(),
                path("multiplier2_final.zkey"),
            )
        }

        #[test]
        fn invalid_input_json_is_an_error() {
            assert!(prove_rust_witness("not json").is_err());
            assert!(prove_rust_witness("[]").is_err());
        }

        #[test]
        fn snarkjs_style_inputs_are_accepted() {
            for input in [
                r#"{"a":2,"b":3}"#,
                r#"{"a":"2","b":"3"}"#,
                r#"{"a":[2],"b":["3"]}"#,
                r#"{"a":[["2"]],"b":3}"#,
            ] {
                let proof = prove_rust_witness(input).unwrap_or_else(|e| panic!("{input}: {e:#}"));
                let public: Vec<String> = proof.pub_inputs.clone().into();
                assert_eq!(public, ["6", "2"], "{input}");
                assert!(CircomProver::verify(
                    ProofLib::Arkworks,
                    proof,
                    path("multiplier2_final.zkey")
                )
                .unwrap());
            }
        }

        #[test]
        fn non_integer_input_is_an_error() {
            for a in [
                "true",
                "null",
                "{}",
                "1.5",
                "1e30",
                r#""x""#,
                r#""""#,
                r#"["2",null]"#,
            ] {
                let input = format!(r#"{{"a":{a},"b":"3"}}"#);
                assert!(prove_rust_witness(&input).is_err(), "{input}");
            }
        }

        #[test]
        fn errors_do_not_leak_input_values() {
            for input in [
                r#"{"a":["987654321notanumber"],"b":["2"]}"#,
                r#"{"a":987654321.5,"b":["2"]}"#,
            ] {
                let err = format!("{:#}", prove_rust_witness(input).unwrap_err());
                assert!(!err.contains("987654321"), "{err}");
            }
            let err = PublicInputs::parse_decimal(&["987654321x".to_string()]).unwrap_err();
            assert!(!format!("{err:#}").contains("987654321"));
        }

        #[cfg(not(feature = "circom-witnesscalc"))]
        #[test]
        fn disabled_witness_backend_is_an_error() {
            fn unused(_: &str) -> anyhow::Result<Vec<u8>> {
                Ok(vec![])
            }
            let result = CircomProver::prove(
                ProofLib::Arkworks,
                WitnessFn::CircomWitnessCalc(unused),
                "{}".to_string(),
                path("multiplier2_final.zkey"),
            );
            assert!(result.is_err());
        }

        #[test]
        fn parse_decimal_rejects_non_numbers() {
            assert!(PublicInputs::parse_decimal(&["x".to_string()]).is_err());
            assert_eq!(
                PublicInputs::parse_decimal(&["7".to_string()]).unwrap(),
                PublicInputs(vec![7u32.into()])
            );
        }
    }

    #[cfg(not(feature = "arkworks"))]
    #[test]
    fn disabled_proof_backend_is_an_error() {
        let result = CircomProver::verify(
            ProofLib::Arkworks,
            CircomProof {
                proof: Default::default(),
                pub_inputs: crate::prover::PublicInputs(vec![]),
            },
            String::new(),
        );
        assert!(result.is_err());
    }
}
