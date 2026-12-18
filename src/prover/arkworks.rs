use anyhow::bail;
use anyhow::Result;
use ark_bls12_381::Bls12_381;
use ark_bn254::Bn254;
use ark_crypto_primitives::snark::SNARK;
use ark_ec::pairing::Pairing;
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::{prepare_verifying_key, Groth16, ProvingKey, VerifyingKey};
use ark_relations::r1cs::ConstraintMatrices;
use ark_std::UniformRand;
use num_bigint::BigUint;
use rand::prelude::*;
use std::{fs::File, thread::JoinHandle};

use super::{
    ark_circom::{
        read_proving_key, read_zkey, zkey_curve, CircomReduction, Curve, FieldSerialization,
    },
    CircomProof, PublicInputs,
};

pub fn generate_circom_proof(
    zkey_path: String,
    witness_thread: JoinHandle<Vec<BigUint>>,
) -> Result<CircomProof> {
    prove_with(&zkey_path, || {
        witness_thread
            .join()
            .map_err(|_| anyhow::anyhow!("witness thread panicked"))
    })
}

pub(crate) fn prove_with(
    zkey_path: &str,
    witness: impl FnOnce() -> Result<Vec<BigUint>>,
) -> Result<CircomProof> {
    let curve = zkey_curve(zkey_path)?;
    let mut reader = std::io::BufReader::new(File::open(zkey_path)?);
    let (proof, pub_inputs) = match curve {
        Curve::Bn254 => {
            let (proving_key, matrices) = read_zkey::<_, Bn254>(&mut reader)?;
            let (ark_proof, public_inputs) = prove(proving_key, matrices, witness()?)?;
            (ark_proof.into(), public_inputs)
        }
        Curve::Bls12_381 => {
            let (proving_key, matrices) = read_zkey::<_, Bls12_381>(&mut reader)?;
            let (ark_proof, public_inputs) = prove(proving_key, matrices, witness()?)?;
            (ark_proof.into(), public_inputs)
        }
    };
    Ok(CircomProof {
        proof,
        pub_inputs: PublicInputs(pub_inputs),
    })
}

/// Returns `Ok(false)` for malformed proofs or out-of-range inputs; the curve comes from the zkey.
pub fn verify_circom_proof(zkey_path: String, proof: CircomProof) -> Result<bool> {
    let curve = zkey_curve(&zkey_path)?;
    let mut reader = std::io::BufReader::new(File::open(&zkey_path)?);
    match curve {
        Curve::Bn254 => {
            let vk = read_proving_key::<_, Bn254>(&mut reader)?.vk;
            verify(vk, proof.proof.try_to_bn254(), proof.pub_inputs)
        }
        Curve::Bls12_381 => {
            let vk = read_proving_key::<_, Bls12_381>(&mut reader)?.vk;
            verify(vk, proof.proof.try_to_bls12_381(), proof.pub_inputs)
        }
    }
}

fn prove<T: Pairing + FieldSerialization>(
    pkey: ProvingKey<T>,
    matrices: ConstraintMatrices<T::ScalarField>,
    witness: Vec<BigUint>,
) -> Result<(ark_groth16::Proof<T>, Vec<BigUint>)> {
    // a_query holds one entry per variable (instance and witness) in the zkey.
    if witness.len() != pkey.a_query.len() {
        bail!(
            "witness has {} values, zkey expects {}",
            witness.len(),
            pkey.a_query.len()
        );
    }
    let witness_fr = witness
        .iter()
        .map(|v| T::ScalarField::from(v.clone()))
        .collect::<Vec<_>>();
    let mut rng = thread_rng();
    let rng = &mut rng;
    let r = T::ScalarField::rand(rng);
    let s = T::ScalarField::rand(rng);
    let public_inputs = witness_fr[1..matrices.num_instance_variables]
        .iter()
        .map(|scalar| BigUint::from_bytes_le(scalar.into_bigint().to_bytes_le().as_ref()))
        .collect::<Vec<BigUint>>();
    let ark_proof = Groth16::<T, CircomReduction>::create_proof_with_reduction_and_matrices(
        &pkey,
        r,
        s,
        &matrices,
        matrices.num_instance_variables,
        matrices.num_constraints,
        witness_fr.as_slice(),
    )?;
    Ok((ark_proof, public_inputs))
}

fn verify<T: Pairing + FieldSerialization>(
    vk: VerifyingKey<T>,
    proof: Option<ark_groth16::Proof<T>>,
    pub_inputs: PublicInputs,
) -> Result<bool> {
    if pub_inputs.0.len() + 1 != vk.gamma_abc_g1.len() {
        bail!(
            "expected {} public inputs, got {}",
            vk.gamma_abc_g1.len().saturating_sub(1),
            pub_inputs.0.len()
        );
    }
    let modulus: BigUint = T::ScalarField::MODULUS.into();
    let Some(proof) = proof else {
        return Ok(false);
    };
    if pub_inputs.0.iter().any(|v| *v >= modulus) {
        return Ok(false);
    }
    let inputs = pub_inputs
        .0
        .into_iter()
        .map(T::ScalarField::from)
        .collect::<Vec<_>>();
    let pvk = prepare_verifying_key(&vk);
    Ok(Groth16::<T, CircomReduction>::verify_with_processed_vk(
        &pvk, &inputs, &proof,
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prover::circom::{Proof, G1, G2};
    use ark_ec::short_weierstrass::Affine;
    use ark_ec::short_weierstrass::SWCurveConfig;
    use std::str::FromStr;

    const NAMES: [&str; 4] = ["multiplier2", "multiplier2_bls", "mux16", "mux16_bls"];

    fn zkey(name: &str) -> String {
        match name {
            "multiplier2" => "./test-vectors/multiplier2_final.zkey".to_string(),
            _ => format!("./test-vectors/{name}.zkey"),
        }
    }

    fn strings(name: &str, suffix: &str) -> Vec<BigUint> {
        let text = std::fs::read_to_string(format!("./test-vectors/{name}.{suffix}.json")).unwrap();
        serde_json::from_str::<Vec<String>>(&text)
            .unwrap()
            .iter()
            .map(|s| BigUint::from_str(s).unwrap())
            .collect()
    }

    fn snarkjs_proof(name: &str) -> CircomProof {
        let text = std::fs::read_to_string(format!("./test-vectors/{name}.proof.json")).unwrap();
        CircomProof {
            proof: Proof::from_snarkjs_json(&text).unwrap(),
            pub_inputs: PublicInputs(strings(name, "public")),
        }
    }

    fn is_bls(name: &str) -> bool {
        name.ends_with("_bls")
    }

    fn scalar_modulus(name: &str) -> BigUint {
        if is_bls(name) {
            ark_bls12_381::Fr::MODULUS.into()
        } else {
            ark_bn254::Fr::MODULUS.into()
        }
    }

    fn base_modulus(name: &str) -> BigUint {
        if is_bls(name) {
            ark_bls12_381::Fq::MODULUS.into()
        } else {
            ark_bn254::Fq::MODULUS.into()
        }
    }

    fn cofactor_point<P: SWCurveConfig>(x_of: impl Fn(u64) -> P::BaseField) -> Affine<P> {
        (1u64..)
            .filter_map(|i| Affine::<P>::get_point_from_x_unchecked(x_of(i), false))
            .find(|p| !p.is_in_correct_subgroup_assuming_on_curve())
            .unwrap()
    }

    fn off_subgroup_g2(name: &str) -> G2 {
        if is_bls(name) {
            let p = cofactor_point::<ark_bls12_381::g2::Config>(|i| {
                ark_bls12_381::Fq2::new(ark_bls12_381::Fq::from(i), ark_bls12_381::Fq::from(1u64))
            });
            G2::from_bls12_381(&p)
        } else {
            let p = cofactor_point::<ark_bn254::g2::Config>(|i| {
                ark_bn254::Fq2::new(ark_bn254::Fq::from(i), ark_bn254::Fq::from(1u64))
            });
            G2::from_bn254(&p)
        }
    }

    fn off_subgroup_g1_bls() -> G1 {
        let p = cofactor_point::<ark_bls12_381::g1::Config>(ark_bls12_381::Fq::from);
        G1::from_bls12_381(&p)
    }

    fn assert_rejected(name: &str, case: &str, proof: CircomProof) {
        assert!(
            !verify_circom_proof(zkey(name), proof).unwrap(),
            "{name}: {case}"
        );
    }

    #[test]
    fn verifies_snarkjs_proofs() {
        for name in NAMES {
            assert!(
                verify_circom_proof(zkey(name), snarkjs_proof(name)).unwrap(),
                "{name}"
            );
        }
    }

    #[test]
    fn prove_then_verify() {
        for name in NAMES {
            let witness = strings(name, "witness");
            let proof = prove_with(&zkey(name), || Ok(witness)).unwrap();
            assert_eq!(proof.pub_inputs, snarkjs_proof(name).pub_inputs, "{name}");
            assert!(verify_circom_proof(zkey(name), proof).unwrap(), "{name}");
        }
    }

    #[test]
    fn rejects_malformed_proofs() {
        for name in ["multiplier2", "multiplier2_bls"] {
            let good = snarkjs_proof(name);
            let mut cases: Vec<(&str, CircomProof)> = Vec::new();

            let mut p = good.clone();
            p.pub_inputs.0[0] += scalar_modulus(name);
            cases.push(("public input + r", p));

            let mut p = good.clone();
            p.proof.a.x += base_modulus(name);
            cases.push(("coordinate + q", p));

            let mut p = good.clone();
            p.pub_inputs.0[0] = scalar_modulus(name);
            cases.push(("public input = r", p));

            let mut p = good.clone();
            p.proof.a.x = base_modulus(name);
            cases.push(("coordinate = q", p));

            let mut p = good.clone();
            p.proof.a.y += 1u32;
            cases.push(("off-curve point", p));

            let mut p = good.clone();
            p.proof.b = off_subgroup_g2(name);
            cases.push(("G2 outside subgroup", p));

            if is_bls(name) {
                let mut p = good.clone();
                p.proof.a = off_subgroup_g1_bls();
                cases.push(("G1 outside subgroup", p));
            }

            let mut p = good.clone();
            p.proof.a.z = BigUint::from(2u32);
            cases.push(("non-canonical z", p));

            let mut p = good.clone();
            p.proof.curve = if is_bls(name) { "bn128" } else { "bls12381" }.to_string();
            cases.push(("curve label mismatch", p));

            for (case, protocol) in [
                ("protocol plonk", "plonk"),
                ("protocol empty", ""),
                ("protocol Groth16", "Groth16"),
            ] {
                let mut p = good.clone();
                p.proof.protocol = protocol.to_string();
                cases.push((case, p));
            }

            for (case, proof) in cases {
                assert_rejected(name, case, proof);
            }
        }
    }

    #[test]
    fn short_witness_is_an_error() {
        for name in NAMES {
            let mut witness = strings(name, "witness");
            witness.pop();
            assert!(prove_with(&zkey(name), || Ok(witness)).is_err(), "{name}");
        }
    }

    #[test]
    fn long_witness_is_an_error() {
        let mut witness = strings("multiplier2", "witness");
        witness.push(BigUint::from(1u32));
        assert!(prove_with(&zkey("multiplier2"), || Ok(witness)).is_err());
    }

    #[test]
    fn failing_witness_closure_is_an_error() {
        let result = prove_with(&zkey("multiplier2"), || anyhow::bail!("no witness"));
        assert!(result.is_err());
    }

    #[test]
    fn panicking_witness_thread_is_an_error() {
        let thread = std::thread::spawn(|| -> Vec<BigUint> { panic!("witness failed") });
        assert!(generate_circom_proof(zkey("multiplier2"), thread).is_err());
    }

    #[test]
    fn wrong_public_input_count_is_an_error() {
        for name in ["multiplier2", "multiplier2_bls"] {
            let mut extra = snarkjs_proof(name);
            extra.pub_inputs.0.push(BigUint::from(1u32));
            assert!(verify_circom_proof(zkey(name), extra).is_err(), "{name}");

            let mut missing = snarkjs_proof(name);
            missing.pub_inputs.0.pop();
            assert!(verify_circom_proof(zkey(name), missing).is_err(), "{name}");
        }
    }

    #[test]
    fn missing_zkey_is_an_error() {
        let path = "./test-vectors/missing.zkey";
        assert!(prove_with(path, || Ok(vec![])).is_err());
        assert!(verify_circom_proof(path.to_string(), snarkjs_proof("multiplier2")).is_err());
    }
}
