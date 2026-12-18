use super::ark_circom::{read_proving_key, zkey_curve, Curve, FieldSerialization};
use super::circom::{CURVE_BLS12_381, CURVE_BN254, PROTOCOL_GROTH16};
use super::PublicInputs;
use crate::CircomProof;
use anyhow::{anyhow, bail, Result};
use ark_bls12_381::Bls12_381;
use ark_bn254::Bn254;
use ark_ec::{pairing::Pairing, AffineRepr};
use ark_ff::{BigInteger, Field, One, PrimeField, Zero};
use num::BigUint;
use num_bigint::BigInt;
use serde_json::{json, Value};
use std::str::FromStr;
use std::thread::JoinHandle;

pub fn generate_circom_proof(
    zkey_path: String,
    witness_thread: JoinHandle<Vec<BigUint>>,
) -> Result<CircomProof> {
    prove_with(&zkey_path, || {
        witness_thread
            .join()
            .map_err(|_| anyhow!("witness thread panicked"))
    })
}

/// Proves with the witness produced by `witness`, which runs after the zkey's curve is known.
pub(crate) fn prove_with(
    zkey_path: &str,
    witness: impl FnOnce() -> Result<Vec<BigUint>>,
) -> Result<CircomProof> {
    let (label, r) = curve_params(zkey_curve(zkey_path)?);
    let witness: Vec<BigInt> = witness()?.into_iter().map(BigInt::from).collect();
    let wtns = rust_rapidsnark::parse_bigints_to_witness_with_prime(witness, &BigInt::from(r))?;
    let result = rust_rapidsnark::groth16_prover_zkey_file_wrapper(zkey_path, wtns)?;

    let mut proof_json: Value = serde_json::from_str(&result.proof)?;
    proof_json["protocol"] = PROTOCOL_GROTH16.into();
    proof_json["curve"] = label.into();
    let proof = super::circom::Proof::from_snarkjs_json(&proof_json.to_string())?;

    let signals: Vec<String> = serde_json::from_str(&result.public_signals)?;
    let pub_inputs = signals
        .iter()
        .map(|s| BigUint::from_str(s).map_err(Into::into))
        .collect::<Result<Vec<_>>>()?;
    Ok(CircomProof {
        proof,
        pub_inputs: PublicInputs(pub_inputs),
    })
}

fn curve_params(curve: Curve) -> (&'static str, BigUint) {
    match curve {
        Curve::Bn254 => (CURVE_BN254, ark_bn254::Fr::MODULUS.into()),
        Curve::Bls12_381 => (CURVE_BLS12_381, ark_bls12_381::Fr::MODULUS.into()),
    }
}

pub fn verify_circom_proof(zkey_path: String, proof: CircomProof) -> Result<bool> {
    let curve = zkey_curve(&zkey_path)?;
    let (label, r) = curve_params(curve);
    let vkey_json = match curve {
        Curve::Bn254 => vkey_json::<Bn254>(&zkey_path, label)?,
        Curve::Bls12_381 => vkey_json::<Bls12_381>(&zkey_path, label)?,
    };
    if vkey_json["nPublic"] != proof.pub_inputs.0.len() {
        bail!(
            "expected {} public inputs, got {}",
            vkey_json["nPublic"],
            proof.pub_inputs.0.len()
        );
    }
    if !proof_and_inputs_valid(curve, &proof.proof, &proof.pub_inputs.0, &r) {
        return Ok(false);
    }
    let inputs: Vec<String> = proof.pub_inputs.into();
    rust_rapidsnark::groth16_verify_wrapper(
        &proof.proof.to_snarkjs_json(),
        &json!(inputs).to_string(),
        &vkey_json.to_string(),
    )
}

/// Rejects invalid points and unreduced inputs before rapidsnark, since verifiers older than v0.1.0 accept them.
fn proof_and_inputs_valid(
    curve: Curve,
    proof: &super::circom::Proof,
    pub_inputs: &[BigUint],
    r: &BigUint,
) -> bool {
    let points_valid = match curve {
        Curve::Bn254 => proof.try_to_bn254().is_some(),
        Curve::Bls12_381 => proof.try_to_bls12_381().is_some(),
    };
    points_valid && pub_inputs.iter().all(|i| i < r)
}

/// Builds the snarkjs verification key without `vk_alphabeta_12`, which rapidsnark does not read.
fn vkey_json<E: Pairing + FieldSerialization>(zkey_path: &str, curve: &str) -> Result<Value> {
    let mut reader = std::io::BufReader::new(std::fs::File::open(zkey_path)?);
    let vk = read_proving_key::<_, E>(&mut reader)?.vk;
    let ic: Vec<Value> = vk.gamma_abc_g1.iter().map(g1_json).collect();
    let n_public = ic
        .len()
        .checked_sub(1)
        .ok_or_else(|| anyhow!("zkey has an empty IC"))?;
    Ok(json!({
        "protocol": PROTOCOL_GROTH16,
        "curve": curve,
        "nPublic": n_public,
        "vk_alpha_1": g1_json(&vk.alpha_g1),
        "vk_beta_2": g2_json(&vk.beta_g2),
        "vk_gamma_2": g2_json(&vk.gamma_g2),
        "vk_delta_2": g2_json(&vk.delta_g2),
        "IC": ic,
    }))
}

fn coords<F: Field>(f: &F) -> Vec<String> {
    f.to_base_prime_field_elements()
        .map(|e| BigUint::from_bytes_le(&e.into_bigint().to_bytes_le()).to_string())
        .collect()
}

/// Projective coordinates as snarkjs writes them: z = 1, or `[0, 1, 0]` for infinity.
fn point_coords<A: AffineRepr>(p: &A) -> [Vec<String>; 3] {
    let (x, y, z) = match p.xy() {
        Some((x, y)) => (x, y, A::BaseField::one()),
        None => (
            A::BaseField::zero(),
            A::BaseField::one(),
            A::BaseField::zero(),
        ),
    };
    [coords(&x), coords(&y), coords(&z)]
}

fn g1_json<A: AffineRepr>(p: &A) -> Value {
    let [x, y, z] = point_coords(p);
    json!([x[0], y[0], z[0]])
}

fn g2_json<A: AffineRepr>(p: &A) -> Value {
    json!(point_coords(p))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prover::ark_circom::ZkeyHeaderReader;
    use crate::prover::circom::{Proof, G1, G2};
    use ark_ec::short_weierstrass::{Affine, SWCurveConfig};

    const NAMES: [&str; 4] = ["multiplier2", "multiplier2_bls", "mux16", "mux16_bls"];

    fn vector(file: &str) -> String {
        format!("{}/test-vectors/{file}", env!("CARGO_MANIFEST_DIR"))
    }

    fn zkey(name: &str) -> String {
        match name {
            "multiplier2" => vector("multiplier2_final.zkey"),
            _ => vector(&format!("{name}.zkey")),
        }
    }

    fn read_json<T: serde::de::DeserializeOwned>(name: &str, ext: &str) -> T {
        let text = std::fs::read_to_string(vector(&format!("{name}.{ext}.json"))).unwrap();
        serde_json::from_str(&text).unwrap()
    }

    fn numbers(name: &str, ext: &str) -> Vec<BigUint> {
        let v: Vec<String> = read_json(name, ext);
        v.iter().map(|s| BigUint::from_str(s).unwrap()).collect()
    }

    fn snarkjs_proof(name: &str) -> CircomProof {
        let text = std::fs::read_to_string(vector(&format!("{name}.proof.json"))).unwrap();
        CircomProof {
            proof: Proof::from_snarkjs_json(&text).unwrap(),
            pub_inputs: PublicInputs(numbers(name, "public")),
        }
    }

    fn verify(name: &str, proof: CircomProof) -> Result<bool> {
        verify_circom_proof(zkey(name), proof)
    }

    #[test]
    fn prove_then_verify() {
        for name in NAMES {
            let proof = prove_with(&zkey(name), || Ok(numbers(name, "witness"))).unwrap();
            assert_eq!(proof.pub_inputs.0, numbers(name, "public"), "{name}");
            assert!(verify(name, proof).unwrap(), "{name}");
        }
    }

    #[test]
    fn verifies_snarkjs_proofs() {
        for name in NAMES {
            assert!(verify(name, snarkjs_proof(name)).unwrap(), "{name}");
        }
    }

    #[test]
    fn vkey_json_matches_snarkjs() {
        for name in NAMES {
            let expected: Value = read_json(name, "vkey");
            let actual = match zkey_curve(&zkey(name)).unwrap() {
                Curve::Bn254 => vkey_json::<Bn254>(&zkey(name), CURVE_BN254),
                Curve::Bls12_381 => vkey_json::<Bls12_381>(&zkey(name), CURVE_BLS12_381),
            }
            .unwrap();
            assert!(actual.get("vk_alphabeta_12").is_none(), "{name}");
            for (key, value) in expected.as_object().unwrap() {
                if key != "vk_alphabeta_12" {
                    assert_eq!(&actual[key], value, "{name}: {key}");
                }
            }
        }
    }

    fn non_subgroup<P: SWCurveConfig>(x: impl Fn(u64) -> P::BaseField) -> Affine<P> {
        (0u64..)
            .filter_map(|i| Affine::<P>::get_point_from_x_unchecked(x(i), false))
            .find(|p| !p.is_in_correct_subgroup_assuming_on_curve())
            .unwrap()
    }

    #[test]
    fn invalid_input_is_rejected() {
        for name in ["multiplier2", "multiplier2_bls"] {
            let bls = name.ends_with("bls");
            let curve = zkey_curve(&zkey(name)).unwrap();
            let mut header = ZkeyHeaderReader::new(&zkey(name));
            header.try_read().unwrap();
            let (q, r) = (header.q.clone(), header.r.clone());
            let check =
                |p: &CircomProof| proof_and_inputs_valid(curve, &p.proof, &p.pub_inputs.0, &r);

            assert!(check(&snarkjs_proof(name)), "{name}: valid");

            let mut cases: Vec<(&str, CircomProof)> = Vec::new();
            let mut case = |label, edit: &dyn Fn(&mut CircomProof)| {
                let mut p = snarkjs_proof(name);
                edit(&mut p);
                cases.push((label, p));
            };
            case("input + r", &|p| p.pub_inputs.0[0] += &r);
            case("coordinate + q", &|p| p.proof.a.x += &q);
            case("input = r", &|p| p.pub_inputs.0[0] = r.clone());
            case("coordinate = q", &|p| p.proof.a.x = q.clone());
            case("curve label mismatch", &|p| {
                p.proof.curve = if bls { CURVE_BN254 } else { CURVE_BLS12_381 }.to_string()
            });
            case("off curve", &|p| p.proof.a.y += 1u32);
            case("non-canonical z", &|p| p.proof.a.z += 1u32);
            case("protocol plonk", &|p| {
                p.proof.protocol = "plonk".to_string()
            });
            case("protocol empty", &|p| p.proof.protocol = String::new());
            case("protocol Groth16", &|p| {
                p.proof.protocol = "Groth16".to_string()
            });
            if bls {
                case("g1 outside subgroup", &|p| {
                    let pt = non_subgroup::<ark_bls12_381::g1::Config>(ark_bls12_381::Fq::from);
                    p.proof.a = G1::from_bls12_381(&pt);
                });
                case("g2 outside subgroup", &|p| {
                    let pt = non_subgroup::<ark_bls12_381::g2::Config>(|i| {
                        ark_bls12_381::Fq2::new(i.into(), 1u64.into())
                    });
                    p.proof.b = G2::from_bls12_381(&pt);
                });
            } else {
                case("g2 outside subgroup", &|p| {
                    let pt = non_subgroup::<ark_bn254::g2::Config>(|i| {
                        ark_bn254::Fq2::new(i.into(), 1u64.into())
                    });
                    p.proof.b = G2::from_bn254(&pt);
                });
            }
            for (label, proof) in cases {
                assert!(!check(&proof), "{name}: {label}");
                assert!(!verify(name, proof).unwrap(), "{name}: {label}");
            }
        }
    }

    #[test]
    fn errors_instead_of_panicking() {
        for name in ["multiplier2", "multiplier2_bls"] {
            let mut proof = snarkjs_proof(name);
            proof.pub_inputs.0.pop();
            assert!(verify(name, proof).is_err(), "{name}: input count");

            let mut proof = snarkjs_proof(name);
            proof.pub_inputs.0.pop();
            proof.proof.a.z += 1u32;
            assert!(verify(name, proof).is_err(), "{name}: count and point");
            assert!(verify_circom_proof("missing.zkey".into(), snarkjs_proof(name)).is_err());

            assert!(prove_with("missing.zkey", || Ok(numbers(name, "witness"))).is_err());
            assert!(prove_with(&zkey(name), || Err(anyhow!("witness failed"))).is_err());

            let thread = std::thread::spawn(|| -> Vec<BigUint> { panic!("witness panic") });
            assert!(generate_circom_proof(zkey(name), thread).is_err());
        }
    }
}
