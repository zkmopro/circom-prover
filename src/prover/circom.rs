// Based on https://github.com/zkmopro/circom-compat/tree/wasm-delete

//! Converts Arkworks types to the BigUint tuples that Solidity Groth16 verifiers expect.
use ark_bls12_381::{
    Bls12_381, Fr as bls12_381_Fr, G1Affine as bls12_381_G1Affine, G2Affine as bls12_381_G2Affine,
};
use ark_bn254::{Bn254, Fr as bn254_Fr, G1Affine as bn254_G1Affine, G2Affine as bn254_G2Affine};
use ark_ec::{
    short_weierstrass::{Affine, SWCurveConfig},
    AffineRepr,
};
use ark_ff::{BigInteger, Field, PrimeField};
use num::BigUint;
use num_traits::{One, Zero};
use serde::{Deserialize, Serialize};
#[cfg(any(feature = "rapidsnark", test))]
use serde_json::{json, Value};
#[cfg(any(feature = "rapidsnark", test))]
use std::str::FromStr;

pub const PROTOCOL_GROTH16: &str = "groth16";
pub const CURVE_BN254: &str = "bn128";
pub const CURVE_BLS12_381: &str = "bls12381";

pub struct Inputs(pub Vec<BigUint>);

impl From<&[bn254_Fr]> for Inputs {
    fn from(src: &[bn254_Fr]) -> Self {
        let els = src.iter().map(|point| point_to_biguint(*point)).collect();
        Self(els)
    }
}

impl From<&[bls12_381_Fr]> for Inputs {
    fn from(src: &[bls12_381_Fr]) -> Self {
        let els = src.iter().map(|point| point_to_biguint(*point)).collect();
        Self(els)
    }
}

impl From<Inputs> for Vec<bn254_Fr> {
    fn from(inputs: Inputs) -> Self {
        inputs.0.into_iter().map(biguint_to_point).collect()
    }
}

impl From<Inputs> for Vec<bls12_381_Fr> {
    fn from(inputs: Inputs) -> Self {
        inputs.0.into_iter().map(biguint_to_point).collect()
    }
}

// Same shape as snarkjs's proof types: https://github.com/DefinitelyTyped/DefinitelyTyped/blob/master/types/snarkjs/index.d.cts
#[derive(Default, Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct G1 {
    pub x: BigUint,
    pub y: BigUint,
    pub z: BigUint,
}

type G1Tup = (BigUint, BigUint, BigUint);

impl G1 {
    pub fn as_tuple(&self) -> (BigUint, BigUint, BigUint) {
        (self.x.clone(), self.y.clone(), self.z.clone())
    }

    /// Returns `None` unless the point is canonical, on the curve and in the prime-order subgroup.
    pub(crate) fn checked<P: SWCurveConfig>(&self) -> Option<Affine<P>> {
        checked_affine(
            std::slice::from_ref(&self.x),
            std::slice::from_ref(&self.y),
            std::slice::from_ref(&self.z),
        )
    }

    pub fn to_bn254(self) -> bn254_G1Affine {
        self.checked::<ark_bn254::g1::Config>()
            .expect("invalid BN254 G1 point")
    }

    pub fn from_bn254(p: &bn254_G1Affine) -> Self {
        Self::from_affine(p)
    }

    pub fn to_bls12_381(self) -> bls12_381_G1Affine {
        self.checked::<ark_bls12_381::g1::Config>()
            .expect("invalid BLS12-381 G1 point")
    }

    pub fn from_bls12_381(p: &bls12_381_G1Affine) -> Self {
        Self::from_affine(p)
    }

    fn from_affine<P: SWCurveConfig>(p: &Affine<P>) -> Self {
        match p.xy() {
            Some((x, y)) => {
                let coord = |f: P::BaseField| {
                    point_to_biguint(f.to_base_prime_field_elements().next().unwrap())
                };
                Self {
                    x: coord(x),
                    y: coord(y),
                    z: BigUint::one(),
                }
            }
            None => Self {
                x: BigUint::zero(),
                y: BigUint::one(),
                z: BigUint::zero(),
            },
        }
    }
}

#[derive(Default, Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct G2 {
    pub x: [BigUint; 2],
    pub y: [BigUint; 2],
    pub z: [BigUint; 2],
}

type G2Tup = ([BigUint; 2], [BigUint; 2], [BigUint; 2]);

impl G2 {
    // c1 comes first, as in snarkjs's Solidity calldata.
    pub fn as_tuple(&self) -> G2Tup {
        (
            [self.x[1].clone(), self.x[0].clone()],
            [self.y[1].clone(), self.y[0].clone()],
            [self.z[1].clone(), self.z[0].clone()],
        )
    }

    /// Returns `None` unless the point is canonical, on the curve and in the prime-order subgroup.
    pub(crate) fn checked<P: SWCurveConfig>(&self) -> Option<Affine<P>> {
        checked_affine(&self.x, &self.y, &self.z)
    }

    pub fn to_bn254(self) -> bn254_G2Affine {
        self.checked::<ark_bn254::g2::Config>()
            .expect("invalid BN254 G2 point")
    }

    pub fn from_bn254(p: &bn254_G2Affine) -> Self {
        Self::from_affine(p)
    }

    pub fn to_bls12_381(self) -> bls12_381_G2Affine {
        self.checked::<ark_bls12_381::g2::Config>()
            .expect("invalid BLS12-381 G2 point")
    }

    pub fn from_bls12_381(p: &bls12_381_G2Affine) -> Self {
        Self::from_affine(p)
    }

    fn from_affine<P: SWCurveConfig>(p: &Affine<P>) -> Self {
        let pair = |f: &P::BaseField| {
            let mut c = f.to_base_prime_field_elements().map(point_to_biguint);
            [c.next().unwrap(), c.next().unwrap()]
        };
        match p.xy() {
            Some((x, y)) => Self {
                x: pair(&x),
                y: pair(&y),
                z: [BigUint::one(), BigUint::zero()],
            },
            None => Self {
                x: [BigUint::zero(), BigUint::zero()],
                y: [BigUint::one(), BigUint::zero()],
                z: [BigUint::zero(), BigUint::zero()],
            },
        }
    }
}

#[derive(Default, Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Proof {
    pub a: G1,
    pub b: G2,
    pub c: G1,
    pub protocol: String,
    pub curve: String,
}

impl Proof {
    pub fn as_tuple(&self) -> (G1Tup, G2Tup, G1Tup) {
        (self.a.as_tuple(), self.b.as_tuple(), self.c.as_tuple())
    }

    /// `None` if any point fails the checks in `G1::checked`; ignores `protocol` and `curve`.
    fn points_bn254(&self) -> Option<ark_groth16::Proof<Bn254>> {
        Some(ark_groth16::Proof {
            a: self.a.checked::<ark_bn254::g1::Config>()?,
            b: self.b.checked::<ark_bn254::g2::Config>()?,
            c: self.c.checked::<ark_bn254::g1::Config>()?,
        })
    }

    /// `None` if any point fails the checks in `G1::checked`; ignores `protocol` and `curve`.
    fn points_bls12_381(&self) -> Option<ark_groth16::Proof<Bls12_381>> {
        Some(ark_groth16::Proof {
            a: self.a.checked::<ark_bls12_381::g1::Config>()?,
            b: self.b.checked::<ark_bls12_381::g2::Config>()?,
            c: self.c.checked::<ark_bls12_381::g1::Config>()?,
        })
    }

    /// Like `points_bn254`, but also `None` unless the labels are groth16 and bn128.
    pub(crate) fn try_to_bn254(&self) -> Option<ark_groth16::Proof<Bn254>> {
        (self.protocol == PROTOCOL_GROTH16 && self.curve == CURVE_BN254)
            .then(|| self.points_bn254())
            .flatten()
    }

    /// Like `points_bls12_381`, but also `None` unless the labels are groth16 and bls12381.
    pub(crate) fn try_to_bls12_381(&self) -> Option<ark_groth16::Proof<Bls12_381>> {
        (self.protocol == PROTOCOL_GROTH16 && self.curve == CURVE_BLS12_381)
            .then(|| self.points_bls12_381())
            .flatten()
    }

    #[cfg(any(feature = "rapidsnark", test))]
    pub(crate) fn from_snarkjs_json(json: &str) -> anyhow::Result<Self> {
        let v: Value = serde_json::from_str(json)?;
        let dec = |s: &Value| -> anyhow::Result<BigUint> {
            let s = s
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("proof coordinate is not a string"))?;
            Ok(BigUint::from_str(s)?)
        };
        let g1 = |key: &str| -> anyhow::Result<G1> {
            match v[key].as_array().map(Vec::as_slice) {
                Some([x, y, z]) => Ok(G1 {
                    x: dec(x)?,
                    y: dec(y)?,
                    z: dec(z)?,
                }),
                _ => anyhow::bail!("{key} must hold 3 coordinates"),
            }
        };
        let pair = |p: &Value| -> anyhow::Result<[BigUint; 2]> {
            match p.as_array().map(Vec::as_slice) {
                Some([c0, c1]) => Ok([dec(c0)?, dec(c1)?]),
                _ => anyhow::bail!("pi_b entries must hold 2 coordinates"),
            }
        };
        let b = match v["pi_b"].as_array().map(Vec::as_slice) {
            Some([x, y, z]) => G2 {
                x: pair(x)?,
                y: pair(y)?,
                z: pair(z)?,
            },
            _ => anyhow::bail!("pi_b must hold 3 coordinate pairs"),
        };
        let text = |key: &str| -> anyhow::Result<String> {
            Ok(v[key]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("{key} must be a string"))?
                .to_string())
        };
        Ok(Self {
            a: g1("pi_a")?,
            b,
            c: g1("pi_c")?,
            protocol: text("protocol")?,
            curve: text("curve")?,
        })
    }

    #[cfg(any(feature = "rapidsnark", test))]
    pub(crate) fn to_snarkjs_json(&self) -> String {
        let s = |n: &BigUint| Value::String(n.to_string());
        let g1 = |p: &G1| json!([s(&p.x), s(&p.y), s(&p.z)]);
        let pair = |p: &[BigUint; 2]| json!([s(&p[0]), s(&p[1])]);
        json!({
            "pi_a": g1(&self.a),
            "pi_b": [pair(&self.b.x), pair(&self.b.y), pair(&self.b.z)],
            "pi_c": g1(&self.c),
            "protocol": self.protocol,
            "curve": self.curve,
        })
        .to_string()
    }
}

impl From<ark_groth16::Proof<Bn254>> for Proof {
    fn from(proof: ark_groth16::Proof<Bn254>) -> Self {
        Self {
            a: G1::from_bn254(&proof.a),
            b: G2::from_bn254(&proof.b),
            c: G1::from_bn254(&proof.c),
            protocol: PROTOCOL_GROTH16.to_string(),
            curve: CURVE_BN254.to_string(),
        }
    }
}

impl From<ark_groth16::Proof<Bls12_381>> for Proof {
    fn from(proof: ark_groth16::Proof<Bls12_381>) -> Self {
        Self {
            a: G1::from_bls12_381(&proof.a),
            b: G2::from_bls12_381(&proof.b),
            c: G1::from_bls12_381(&proof.c),
            protocol: PROTOCOL_GROTH16.to_string(),
            curve: CURVE_BLS12_381.to_string(),
        }
    }
}

/// Ignores the `protocol` and `curve` labels. Panics if any point fails the checks in
/// `G1::checked`.
impl From<Proof> for ark_groth16::Proof<Bn254> {
    fn from(src: Proof) -> Self {
        src.points_bn254().expect("invalid BN254 proof")
    }
}

/// Ignores the `protocol` and `curve` labels. Panics if any point fails the checks in
/// `G1::checked`.
impl From<Proof> for ark_groth16::Proof<Bls12_381> {
    fn from(src: Proof) -> Self {
        src.points_bls12_381().expect("invalid BLS12-381 proof")
    }
}

/// Builds a field element from its base-field coordinates, rejecting any coordinate >= the modulus.
fn checked_field<F: Field>(coords: &[BigUint]) -> Option<F> {
    let modulus: BigUint = <F::BasePrimeField as PrimeField>::MODULUS.into();
    let elems = coords
        .iter()
        .map(|c| (*c < modulus).then(|| F::BasePrimeField::from(c.clone())))
        .collect::<Option<Vec<_>>>()?;
    F::from_base_prime_field_elems(elems)
}

/// Accepts snarkjs's canonical forms only: z = 1 for finite points, `[0, 1, 0]` for infinity.
fn checked_affine<P: SWCurveConfig>(
    x: &[BigUint],
    y: &[BigUint],
    z: &[BigUint],
) -> Option<Affine<P>> {
    let unit = |i: usize| {
        if i == 0 {
            BigUint::one()
        } else {
            BigUint::zero()
        }
    };
    let is_const =
        |v: &[BigUint], f: &dyn Fn(usize) -> BigUint| v.iter().enumerate().all(|(i, c)| *c == f(i));
    let zero = |_: usize| BigUint::zero();
    if x.len() != z.len() || y.len() != z.len() {
        return None;
    }
    if is_const(z, &zero) {
        return (is_const(x, &zero) && is_const(y, &unit)).then(Affine::<P>::identity);
    }
    if !is_const(z, &unit) {
        return None;
    }
    let p = Affine::<P>::new_unchecked(checked_field(x)?, checked_field(y)?);
    (p.is_on_curve() && p.is_in_correct_subgroup_assuming_on_curve()).then_some(p)
}

fn biguint_to_point<F: PrimeField>(point: BigUint) -> F {
    checked_field(&[point]).expect("value must be below the field modulus")
}

fn point_to_biguint<F: PrimeField>(point: F) -> BigUint {
    let point = point.into_bigint();
    let point_bytes = point.to_bytes_be();
    BigUint::from_bytes_be(&point_bytes[..])
}

#[cfg(test)]
mod tests {
    use crate::prover::circom::{biguint_to_point, point_to_biguint, Inputs, Proof, G1, G2};
    use num::BigUint;

    mod checked {
        use super::*;
        use ark_ec::{
            short_weierstrass::{Affine, SWCurveConfig},
            AffineRepr,
        };
        use ark_ff::{Field, PrimeField};

        fn big(n: u32) -> BigUint {
            BigUint::from(n)
        }

        fn modulus<P: SWCurveConfig>() -> BigUint {
            <<P::BaseField as Field>::BasePrimeField as PrimeField>::MODULUS.into()
        }

        fn g1_of<P: SWCurveConfig>(p: &Affine<P>) -> G1 {
            let (x, y) = p.xy().unwrap();
            let c = |f: P::BaseField| {
                point_to_biguint(f.to_base_prime_field_elements().next().unwrap())
            };
            G1 {
                x: c(x),
                y: c(y),
                z: big(1),
            }
        }

        fn g2_of<P: SWCurveConfig>(p: &Affine<P>) -> G2 {
            let (x, y) = p.xy().unwrap();
            let c = |f: P::BaseField| {
                let mut it = f.to_base_prime_field_elements().map(point_to_biguint);
                [it.next().unwrap(), it.next().unwrap()]
            };
            G2 {
                x: c(x),
                y: c(y),
                z: [big(1), big(0)],
            }
        }

        // Smallest-x on-curve point outside the prime-order subgroup.
        fn off_subgroup<P: SWCurveConfig>() -> Affine<P> {
            (1u64..)
                .filter_map(|i| {
                    Affine::<P>::get_point_from_x_unchecked(P::BaseField::from(i), false)
                })
                .find(|p| !p.is_in_correct_subgroup_assuming_on_curve())
                .unwrap()
        }

        fn check_g1<P: SWCurveConfig>(has_cofactor: bool) {
            let gen = Affine::<P>::generator();
            let good = g1_of(&gen);
            assert_eq!(good.checked::<P>(), Some(gen));

            let identity = G1 {
                x: big(0),
                y: big(1),
                z: big(0),
            };
            assert_eq!(identity.checked::<P>(), Some(Affine::<P>::identity()));

            let off_curve = G1 {
                x: big(1),
                y: big(1),
                z: big(1),
            };
            assert_eq!(off_curve.checked::<P>(), None);

            let mut oversized = good.clone();
            oversized.x += modulus::<P>();
            assert_eq!(oversized.checked::<P>(), None);

            let mut bad_z = good.clone();
            bad_z.z = big(2);
            assert_eq!(bad_z.checked::<P>(), None);
            bad_z.z = big(0);
            assert_eq!(bad_z.checked::<P>(), None);

            if has_cofactor {
                assert_eq!(g1_of(&off_subgroup::<P>()).checked::<P>(), None);
            }
        }

        fn check_g2<P: SWCurveConfig>() {
            let gen = Affine::<P>::generator();
            let good = g2_of(&gen);
            assert_eq!(good.checked::<P>(), Some(gen));

            let identity = G2 {
                x: [big(0), big(0)],
                y: [big(1), big(0)],
                z: [big(0), big(0)],
            };
            assert_eq!(identity.checked::<P>(), Some(Affine::<P>::identity()));

            let off_curve = G2 {
                x: [big(1), big(0)],
                y: [big(1), big(0)],
                z: [big(1), big(0)],
            };
            assert_eq!(off_curve.checked::<P>(), None);

            let mut oversized = good.clone();
            oversized.y[1] += modulus::<P>();
            assert_eq!(oversized.checked::<P>(), None);

            let mut bad_z = good.clone();
            bad_z.z = [big(1), big(1)];
            assert_eq!(bad_z.checked::<P>(), None);
            bad_z.z = [big(0), big(1)];
            assert_eq!(bad_z.checked::<P>(), None);

            assert_eq!(g2_of(&off_subgroup::<P>()).checked::<P>(), None);
        }

        #[test]
        fn bn254_g1() {
            check_g1::<ark_bn254::g1::Config>(false);
        }

        #[test]
        fn bn254_g2() {
            check_g2::<ark_bn254::g2::Config>();
        }

        #[test]
        fn bls12_381_g1() {
            check_g1::<ark_bls12_381::g1::Config>(true);
        }

        #[test]
        fn bls12_381_g2() {
            check_g2::<ark_bls12_381::g2::Config>();
        }

        #[test]
        fn identity_round_trips() {
            let g1 = G1::from_bn254(&ark_bn254::G1Affine::identity());
            assert_eq!(
                (g1.x.clone(), g1.y.clone(), g1.z.clone()),
                (big(0), big(1), big(0))
            );
            assert!(g1.to_bn254().is_zero());
            let g2 = G2::from_bls12_381(&ark_bls12_381::G2Affine::identity());
            assert!(g2.to_bls12_381().is_zero());
        }

        #[test]
        #[should_panic(expected = "invalid BN254 G1 point")]
        fn to_bn254_panics_on_invalid_point() {
            let _ = G1 {
                x: big(1),
                y: big(1),
                z: big(1),
            }
            .to_bn254();
        }

        #[test]
        #[should_panic(expected = "below the field modulus")]
        fn oversized_value_is_not_truncated() {
            let _: ark_bn254::Fr = biguint_to_point(BigUint::from(1u8) << 300);
        }

        #[test]
        fn proof_vectors_round_trip() {
            for name in ["multiplier2", "multiplier2_bls", "mux16", "mux16_bls"] {
                let text =
                    std::fs::read_to_string(format!("./test-vectors/{name}.proof.json")).unwrap();
                let proof = Proof::from_snarkjs_json(&text).unwrap();
                let original: serde_json::Value = serde_json::from_str(&text).unwrap();
                let again: serde_json::Value =
                    serde_json::from_str(&proof.to_snarkjs_json()).unwrap();
                assert_eq!(original, again, "{name}");
                if name.ends_with("_bls") {
                    assert!(proof.try_to_bls12_381().is_some(), "{name}");
                    assert!(proof.try_to_bn254().is_none(), "{name}");
                } else {
                    assert!(proof.try_to_bn254().is_some(), "{name}");
                    assert!(proof.try_to_bls12_381().is_none(), "{name}");
                }
            }
        }

        #[test]
        fn from_ignores_labels() {
            for name in ["multiplier2", "multiplier2_bls"] {
                let bls = name.ends_with("_bls");
                let text =
                    std::fs::read_to_string(format!("./test-vectors/{name}.proof.json")).unwrap();
                let good = Proof::from_snarkjs_json(&text).unwrap();
                let other_curve = if bls { "bn128" } else { "bls12381" };
                for (protocol, curve) in [
                    ("", good.curve.as_str()),
                    ("Groth16", good.curve.as_str()),
                    ("groth16", other_curve),
                ] {
                    let case = format!("{name}: {protocol:?} {curve:?}");
                    let p = Proof {
                        protocol: protocol.to_string(),
                        curve: curve.to_string(),
                        ..good.clone()
                    };
                    if bls {
                        assert!(p.try_to_bls12_381().is_none(), "{case}");
                        let converted = ark_groth16::Proof::<ark_bls12_381::Bls12_381>::from(p);
                        assert_eq!(Some(converted), good.try_to_bls12_381(), "{case}");
                    } else {
                        assert!(p.try_to_bn254().is_none(), "{case}");
                        let converted = ark_groth16::Proof::<ark_bn254::Bn254>::from(p);
                        assert_eq!(Some(converted), good.try_to_bn254(), "{case}");
                    }
                }
            }
        }

        #[test]
        #[should_panic(expected = "invalid BN254 proof")]
        fn from_panics_on_invalid_bn254_point() {
            let text = std::fs::read_to_string("./test-vectors/multiplier2.proof.json").unwrap();
            let mut proof = Proof::from_snarkjs_json(&text).unwrap();
            proof.a.y += 1u32;
            let _ = ark_groth16::Proof::<ark_bn254::Bn254>::from(proof);
        }

        #[test]
        #[should_panic(expected = "invalid BLS12-381 proof")]
        fn from_panics_on_invalid_bls12_381_point() {
            let text =
                std::fs::read_to_string("./test-vectors/multiplier2_bls.proof.json").unwrap();
            let mut proof = Proof::from_snarkjs_json(&text).unwrap();
            proof.a.y += 1u32;
            let _ = ark_groth16::Proof::<ark_bls12_381::Bls12_381>::from(proof);
        }

        #[test]
        fn malformed_json_is_an_error() {
            assert!(Proof::from_snarkjs_json("{}").is_err());
            assert!(Proof::from_snarkjs_json("not json").is_err());
        }
    }

    mod bn254 {
        use super::*;
        use ark_bn254::{Bn254, Fq, Fr, G1Affine, G2Affine};
        use ark_std::UniformRand;

        fn fq() -> Fq {
            Fq::from(2)
        }

        fn fr() -> Fr {
            Fr::from(2)
        }

        fn g1() -> G1Affine {
            let rng = &mut ark_std::test_rng();
            G1Affine::rand(rng)
        }

        fn g2() -> G2Affine {
            let rng = &mut ark_std::test_rng();
            G2Affine::rand(rng)
        }

        #[test]
        fn convert_fq() {
            let el = fq();
            let el2 = point_to_biguint(el);
            let el3: Fq = biguint_to_point(el2.clone());
            let el4 = point_to_biguint(el3);
            assert_eq!(el, el3);
            assert_eq!(el2, el4);
        }

        #[test]
        fn convert_fr() {
            let el = fr();
            let el2 = point_to_biguint(el);
            let el3: Fr = biguint_to_point(el2.clone());
            let el4 = point_to_biguint(el3);
            assert_eq!(el, el3);
            assert_eq!(el2, el4);
        }

        #[test]
        fn convert_g1() {
            let el = g1();
            let el2 = G1::from_bn254(&el);
            let el3: G1Affine = el2.clone().to_bn254();
            let el4 = G1::from_bn254(&el3);
            assert_eq!(el, el3);
            assert_eq!(el2, el4);
        }

        #[test]
        fn convert_g2() {
            let el = g2();
            let el2 = G2::from_bn254(&el);
            let el3: G2Affine = el2.clone().to_bn254();
            let el4 = G2::from_bn254(&el3);
            assert_eq!(el, el3);
            assert_eq!(el2, el4);
        }

        #[test]
        fn convert_proof() {
            let p = ark_groth16::Proof::<Bn254> {
                a: g1(),
                b: g2(),
                c: g1(),
            };
            let p2 = Proof::from(p.clone());
            let p3 = ark_groth16::Proof::from(p2);
            assert_eq!(p, p3);
        }

        #[test]
        fn convert_fr_inputs_to_biguint() {
            let bn254_1 = Fr::from(1u32);
            let bn254_2 = Fr::from(2u32);
            let bn254_3 = Fr::from(3u32);

            let bn254_slice: &[Fr] = &[bn254_1, bn254_2, bn254_3];

            let result: Inputs = bn254_slice.into();

            assert_eq!(result.0.len(), 3);

            assert_eq!(result.0[0], BigUint::from(1u32));
            assert_eq!(result.0[1], BigUint::from(2u32));
            assert_eq!(result.0[2], BigUint::from(3u32));
        }

        #[test]
        fn convert_biguint_to_fr_inputs() {
            let biguint1 = BigUint::from(1u32);
            let biguint2 = BigUint::from(2u32);
            let biguint3 = BigUint::from(3u32);

            let inputs = Inputs(vec![biguint1, biguint2, biguint3]);

            let result: Vec<Fr> = inputs.into();

            assert_eq!(result.len(), 3);

            assert_eq!(result[0], Fr::from(BigUint::from(1u32)));
            assert_eq!(result[1], Fr::from(BigUint::from(2u32)));
            assert_eq!(result[2], Fr::from(BigUint::from(3u32)));
        }
    }

    mod bls12_381 {
        use super::*;
        use ark_bls12_381::{Bls12_381, Fq, Fr, G1Affine, G2Affine};
        use ark_std::UniformRand;

        fn fq() -> Fq {
            Fq::from(2)
        }

        fn fr() -> Fr {
            Fr::from(2)
        }

        fn g1() -> G1Affine {
            let rng = &mut ark_std::test_rng();
            G1Affine::rand(rng)
        }

        fn g2() -> G2Affine {
            let rng = &mut ark_std::test_rng();
            G2Affine::rand(rng)
        }

        #[test]
        fn convert_fq() {
            let el = fq();
            let el2 = point_to_biguint(el);
            let el3: Fq = biguint_to_point(el2.clone());
            let el4 = point_to_biguint(el3);
            assert_eq!(el, el3);
            assert_eq!(el2, el4);
        }

        #[test]
        fn convert_fr() {
            let el = fr();
            let el2 = point_to_biguint(el);
            let el3: Fr = biguint_to_point(el2.clone());
            let el4 = point_to_biguint(el3);
            assert_eq!(el, el3);
            assert_eq!(el2, el4);
        }

        #[test]
        fn convert_g1() {
            let el = g1();
            let el2 = G1::from_bls12_381(&el);
            let el3: G1Affine = el2.clone().to_bls12_381();
            let el4 = G1::from_bls12_381(&el3);
            assert_eq!(el, el3);
            assert_eq!(el2, el4);
        }

        #[test]
        fn convert_g2() {
            let el = g2();
            let el2 = G2::from_bls12_381(&el);
            let el3: G2Affine = el2.clone().to_bls12_381();
            let el4 = G2::from_bls12_381(&el3);
            assert_eq!(el, el3);
            assert_eq!(el2, el4);
        }

        #[test]
        fn convert_proof() {
            let p = ark_groth16::Proof::<Bls12_381> {
                a: g1(),
                b: g2(),
                c: g1(),
            };
            let p2 = Proof::from(p.clone());
            let p3 = ark_groth16::Proof::from(p2);
            assert_eq!(p, p3);
        }

        #[test]
        fn convert_fr_inputs_to_biguint() {
            let bn254_1 = Fr::from(1u32);
            let bn254_2 = Fr::from(2u32);
            let bn254_3 = Fr::from(3u32);

            let bn254_slice: &[Fr] = &[bn254_1, bn254_2, bn254_3];

            let result: Inputs = bn254_slice.into();

            assert_eq!(result.0.len(), 3);

            assert_eq!(result.0[0], BigUint::from(1u32));
            assert_eq!(result.0[1], BigUint::from(2u32));
            assert_eq!(result.0[2], BigUint::from(3u32));
        }

        #[test]
        fn convert_biguint_to_fr_inputs() {
            let biguint1 = BigUint::from(1u32);
            let biguint2 = BigUint::from(2u32);
            let biguint3 = BigUint::from(3u32);

            let inputs = Inputs(vec![biguint1, biguint2, biguint3]);

            let result: Vec<Fr> = inputs.into();

            assert_eq!(result.len(), 3);

            assert_eq!(result[0], Fr::from(BigUint::from(1u32)));
            assert_eq!(result[1], Fr::from(BigUint::from(2u32)));
            assert_eq!(result[2], Fr::from(BigUint::from(3u32)));
        }
    }
}
