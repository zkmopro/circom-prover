use anyhow::{anyhow, Result};
use circom::Proof;
use num::BigUint;
use serde::{Deserialize, Serialize};
use std::{str::FromStr, thread::JoinHandle};

pub mod ark_circom;
pub mod circom;

#[cfg(feature = "arkworks")]
pub mod arkworks;
#[cfg(feature = "rapidsnark")]
pub mod rapidsnark;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicInputs(pub Vec<BigUint>);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircomProof {
    pub proof: Proof,
    pub pub_inputs: PublicInputs,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prover::circom::{Proof, G1, G2};
    use num::BigUint;

    #[test]
    fn serde_roundtrip_circom_proof() {
        let a = G1 {
            x: BigUint::from(1u32),
            y: BigUint::from(2u32),
            z: BigUint::from(1u32),
        };
        let b = G2 {
            x: [BigUint::from(3u32), BigUint::from(4u32)],
            y: [BigUint::from(5u32), BigUint::from(6u32)],
            z: [BigUint::from(1u32), BigUint::from(0u32)],
        };
        let c = G1 {
            x: BigUint::from(7u32),
            y: BigUint::from(8u32),
            z: BigUint::from(1u32),
        };
        let proof = Proof {
            a,
            b,
            c,
            protocol: "groth16".to_string(),
            curve: "bn128".to_string(),
        };
        let pub_inputs = PublicInputs(vec![BigUint::from(9u32), BigUint::from(10u32)]);
        let cp = CircomProof { proof, pub_inputs };

        let serialized = serde_json::to_string(&cp).unwrap();
        let deserialized: CircomProof = serde_json::from_str(&serialized).unwrap();
        assert_eq!(cp, deserialized);
    }

    #[test]
    fn parse_decimal_accepts_only_short_digit_strings() {
        let parse = |s: &str| PublicInputs::parse_decimal(&[s.to_string()]);
        for s in ["", "+7", "0_7", " 7", &"9".repeat(79)] {
            assert!(parse(s).is_err(), "{s:?}");
        }

        let huge = "9".repeat(4_000_000);
        let start = std::time::Instant::now();
        assert!(parse(&huge).is_err());
        assert!(start.elapsed() < std::time::Duration::from_secs(1));

        let r_minus_one =
            "21888242871839275222246405745257275088548364400416034343698204186575808495616";
        assert_eq!(parse(r_minus_one).unwrap().0[0].to_string(), r_minus_one);
    }
}

#[derive(Debug, Clone, Copy)]
pub enum ProofLib {
    Arkworks,
    Rapidsnark,
}

pub fn prove(
    lib: ProofLib,
    zkey_path: String,
    witnesses: JoinHandle<Vec<BigUint>>,
) -> Result<CircomProof> {
    match lib {
        #[cfg(feature = "arkworks")]
        ProofLib::Arkworks => arkworks::generate_circom_proof(zkey_path, witnesses),
        #[cfg(feature = "rapidsnark")]
        ProofLib::Rapidsnark => rapidsnark::generate_circom_proof(zkey_path, witnesses),
        #[allow(unreachable_patterns)]
        _ => Err(anyhow!("proof library {lib:?} is not enabled")),
    }
}

/// Like [`prove`], but takes the witness as a closure that runs once the zkey has been read.
pub(crate) fn prove_with(
    lib: ProofLib,
    zkey_path: &str,
    witness: impl FnOnce() -> Result<Vec<BigUint>>,
) -> Result<CircomProof> {
    match lib {
        #[cfg(feature = "arkworks")]
        ProofLib::Arkworks => arkworks::prove_with(zkey_path, witness),
        #[cfg(feature = "rapidsnark")]
        ProofLib::Rapidsnark => rapidsnark::prove_with(zkey_path, witness),
        #[allow(unreachable_patterns)]
        _ => {
            let _ = (zkey_path, witness);
            Err(anyhow!("proof library {lib:?} is not enabled"))
        }
    }
}

pub fn verify(lib: ProofLib, zkey_path: String, proof: CircomProof) -> Result<bool> {
    match lib {
        #[cfg(feature = "arkworks")]
        ProofLib::Arkworks => arkworks::verify_circom_proof(zkey_path, proof),
        #[cfg(feature = "rapidsnark")]
        ProofLib::Rapidsnark => rapidsnark::verify_circom_proof(zkey_path, proof),
        #[allow(unreachable_patterns)]
        _ => Err(anyhow!("proof library {lib:?} is not enabled")),
    }
}

/// Bounds parse time, since BigUint parses decimal in quadratic time. The scalar field moduli of
/// both curves have 77 digits.
const MAX_DECIMAL_LEN: usize = 78;

impl PublicInputs {
    /// Parses decimal strings, returning an error instead of panicking on bad input.
    pub fn parse_decimal(inputs: &[String]) -> Result<Self> {
        inputs
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let digits = (1..=MAX_DECIMAL_LEN).contains(&s.len())
                    && s.bytes().all(|b| b.is_ascii_digit());
                digits
                    .then(|| BigUint::from_str(s).ok())
                    .flatten()
                    .ok_or_else(|| anyhow!("public input {i} is not a decimal integer"))
            })
            .collect::<Result<_>>()
            .map(PublicInputs)
    }
}

impl From<Vec<String>> for PublicInputs {
    fn from(src: Vec<String>) -> Self {
        let pi = src
            .iter()
            .map(|str| BigUint::from_str(str).unwrap())
            .collect();
        PublicInputs(pi)
    }
}

impl From<PublicInputs> for Vec<String> {
    fn from(src: PublicInputs) -> Self {
        src.0.iter().map(|p| p.to_string()).collect()
    }
}
