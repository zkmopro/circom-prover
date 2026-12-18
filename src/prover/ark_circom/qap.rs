// Based on https://github.com/zkmopro/circom-compat/tree/wasm-delete

use ark_ff::PrimeField;
use ark_groth16::r1cs_to_qap::{evaluate_constraint, R1CSToQAP};
use ark_poly::{EvaluationDomain, Radix2EvaluationDomain};
use ark_relations::r1cs::{ConstraintMatrices, ConstraintSystemRef, Matrix, SynthesisError};
use rayon::prelude::*;

/// Witness map that matches snarkjs, which takes H as the odd coefficients of (AB-C) over a domain
/// twice as large and uses it as HZ for the C proof element. Arkworks' default map computes
/// (AB-C)/Z in the evaluation domain instead.
pub struct CircomReduction;

impl R1CSToQAP for CircomReduction {
    /// Same output as `LibsnarkReduction`, but over the snarkjs domain that the witness map uses.
    #[allow(clippy::type_complexity)]
    fn instance_map_with_evaluation<F: PrimeField, D: EvaluationDomain<F>>(
        cs: ConstraintSystemRef<F>,
        t: &F,
    ) -> Result<(Vec<F>, Vec<F>, Vec<F>, F, usize, usize), SynthesisError> {
        let matrices = cs.to_matrices().ok_or(SynthesisError::MissingCS)?;
        let num_constraints = cs.num_constraints();
        let num_inputs = cs.num_instance_variables();
        let domain = snarkjs_domain::<F>(num_constraints + num_inputs)
            .ok_or(SynthesisError::PolynomialDegreeTooLarge)?;
        let zt = domain.evaluate_vanishing_polynomial(*t);
        let u = domain.evaluate_all_lagrange_coefficients(*t);

        let qap_num_variables = (num_inputs - 1) + cs.num_witness_variables();
        let combine = |matrix: &Matrix<F>| {
            let mut out = vec![F::zero(); qap_num_variables + 1];
            for (row, u_i) in matrix.iter().zip(&u) {
                for &(coeff, index) in row {
                    out[index] += *u_i * coeff;
                }
            }
            out
        };
        let mut a = combine(&matrices.a);
        let b = combine(&matrices.b);
        let c = combine(&matrices.c);
        for (a_i, u_i) in a.iter_mut().zip(&u[num_constraints..]).take(num_inputs) {
            *a_i += u_i;
        }

        Ok((a, b, c, zt, qap_num_variables, domain.size()))
    }

    fn witness_map_from_matrices<F: PrimeField, D: EvaluationDomain<F>>(
        matrices: &ConstraintMatrices<F>,
        num_inputs: usize,
        num_constraints: usize,
        full_assignment: &[F],
    ) -> Result<Vec<F>, SynthesisError> {
        let zero = F::zero();
        let domain = snarkjs_domain::<F>(num_constraints + num_inputs)
            .ok_or(SynthesisError::PolynomialDegreeTooLarge)?;
        let domain_size = domain.size();

        let mut a = vec![zero; domain_size];
        let mut b = vec![zero; domain_size];

        a[..num_constraints]
            .par_iter_mut()
            .zip(b[..num_constraints].par_iter_mut())
            .zip(matrices.a.par_iter())
            .zip(matrices.b.par_iter())
            .for_each(|(((a, b), at_i), bt_i)| {
                *a = evaluate_constraint(at_i, full_assignment);
                *b = evaluate_constraint(bt_i, full_assignment);
            });

        {
            let start = num_constraints;
            let end = start + num_inputs;
            a[start..end].clone_from_slice(&full_assignment[..num_inputs]);
        }

        let mut c = vec![zero; domain_size];
        c[..num_constraints]
            .par_iter_mut()
            .zip(&a)
            .zip(&b)
            .for_each(|((c_i, &a), &b)| {
                *c_i = a * b;
            });

        domain.ifft_in_place(&mut a);
        domain.ifft_in_place(&mut b);

        let coset_shift = snarkjs_coset_shift::<F>(domain.log_size_of_group);
        Radix2EvaluationDomain::<F>::distribute_powers_and_mul_by_const(
            &mut a,
            coset_shift,
            F::one(),
        );
        Radix2EvaluationDomain::<F>::distribute_powers_and_mul_by_const(
            &mut b,
            coset_shift,
            F::one(),
        );

        domain.fft_in_place(&mut a);
        domain.fft_in_place(&mut b);

        let mut ab = domain.mul_polynomials_in_evaluation_domain(&a, &b);
        drop(a);
        drop(b);

        domain.ifft_in_place(&mut c);
        Radix2EvaluationDomain::<F>::distribute_powers_and_mul_by_const(
            &mut c,
            coset_shift,
            F::one(),
        );
        domain.fft_in_place(&mut c);

        ab.par_iter_mut()
            .zip(c)
            .for_each(|(ab_i, c_i)| *ab_i -= &c_i);

        Ok(ab)
    }

    fn h_query_scalars<F: PrimeField, D: EvaluationDomain<F>>(
        max_power: usize,
        t: F,
        _: F,
        delta_inverse: F,
    ) -> Result<Vec<F>, SynthesisError> {
        // H has domain-1 powers and Z has domain powers, so HZ has 2*domain-1 powers.
        let mut scalars = (0..2 * max_power + 1)
            .into_par_iter()
            .map(|i| delta_inverse * t.pow([i as u64]))
            .collect::<Vec<_>>();
        let domain_size = scalars.len();
        let domain =
            snarkjs_domain::<F>(domain_size).ok_or(SynthesisError::PolynomialDegreeTooLarge)?;
        domain.ifft_in_place(&mut scalars);
        Ok(scalars.into_par_iter().skip(1).step_by(2).collect())
    }
}

/// Smallest quadratic non-residue, which snarkjs builds its roots of unity from.
fn smallest_nqr<F: PrimeField>() -> F {
    let mut nqr = F::from(2u64);
    while !nqr.legendre().is_qnr() {
        nqr += F::one();
    }
    nqr
}

/// snarkjs's primitive root of unity of order `2^log_size`. Arkworks derives its roots from the
/// field generator instead, which differs from the non-residue on BLS12-381.
fn snarkjs_root<F: PrimeField>(log_size: u32) -> F {
    let mut root = smallest_nqr::<F>().pow(F::TRACE);
    for _ in log_size..F::TWO_ADICITY {
        root.square_in_place();
    }
    root
}

/// Coset shift snarkjs uses for a domain of size `2^log_size`.
fn snarkjs_coset_shift<F: PrimeField>(log_size: u32) -> F {
    if log_size == F::TWO_ADICITY {
        smallest_nqr::<F>().square()
    } else {
        snarkjs_root::<F>(log_size + 1)
    }
}

/// Radix-2 domain whose generator is snarkjs's root. The FFTs read only `group_gen` and
/// `group_gen_inv`.
fn snarkjs_domain<F: PrimeField>(size: usize) -> Option<Radix2EvaluationDomain<F>> {
    let mut domain = Radix2EvaluationDomain::<F>::new(size)?;
    domain.group_gen = snarkjs_root::<F>(domain.log_size_of_group);
    domain.group_gen_inv = domain.group_gen.inverse()?;
    Some(domain)
}

#[cfg(all(test, feature = "arkworks"))]
mod tests {
    use super::*;
    use crate::prover::ark_circom::read_zkey;
    use crate::prover::ark_circom::FieldSerialization;
    use ark_bls12_381::Bls12_381;
    use ark_bn254::Bn254;
    use ark_crypto_primitives::snark::SNARK;
    use ark_ec::pairing::Pairing;
    use ark_ff::{FftField, Field};
    use ark_groth16::{prepare_verifying_key, Groth16};
    use ark_relations::{lc, r1cs::ConstraintSynthesizer};
    use rand::thread_rng;
    use std::fs::File;
    use std::io::BufReader;

    fn parse_all<F: PrimeField>(path: &str) -> Vec<F> {
        let strings: Vec<String> = serde_json::from_reader(File::open(path).unwrap()).unwrap();
        strings
            .iter()
            .map(|s| F::from_str(s).ok().unwrap())
            .collect()
    }

    fn check_roots<F: PrimeField>(curve: &str) {
        let file: std::collections::HashMap<String, Vec<String>> =
            serde_json::from_reader(File::open("test-vectors/snarkjs_roots.json").unwrap())
                .unwrap();
        let expected = &file[curve];
        assert_eq!(expected.len(), F::TWO_ADICITY as usize + 1);
        for (k, e) in expected.iter().enumerate() {
            assert_eq!(
                snarkjs_root::<F>(k as u32),
                F::from_str(e).ok().unwrap(),
                "order 2^{k}"
            );
        }
    }

    #[test]
    fn roots_match_snarkjs_bn254() {
        check_roots::<ark_bn254::Fr>("bn128");
    }

    #[test]
    fn roots_match_snarkjs_bls12_381() {
        check_roots::<ark_bls12_381::Fr>("bls12381");
    }

    #[test]
    fn bn254_roots_equal_arkworks() {
        type F = ark_bn254::Fr;
        for k in 0..=F::TWO_ADICITY {
            assert_eq!(
                Some(snarkjs_root::<F>(k)),
                F::get_root_of_unity(1u64 << k),
                "order 2^{k}"
            );
        }
    }

    #[test]
    fn bn254_coset_shift_equals_arkworks() {
        type F = ark_bn254::Fr;
        for k in 0..F::TWO_ADICITY {
            assert_eq!(
                Some(snarkjs_coset_shift::<F>(k)),
                F::get_root_of_unity(1u64 << (k + 1)),
                "k = {k}"
            );
        }
    }

    fn prove_and_verify<E>(name: &str, zkey: &str)
    where
        E: Pairing + FieldSerialization<Fr = <E as Pairing>::ScalarField>,
    {
        let dir = "test-vectors";
        let mut reader = BufReader::new(File::open(format!("{dir}/{zkey}")).unwrap());
        let (pk, matrices) = read_zkey::<_, E>(&mut reader).unwrap();
        let witness = parse_all::<E::ScalarField>(&format!("{dir}/{name}.witness.json"));
        let public = parse_all::<E::ScalarField>(&format!("{dir}/{name}.public.json"));
        assert_eq!(
            public.as_slice(),
            &witness[1..matrices.num_instance_variables]
        );

        let mut rng = thread_rng();
        let r = <E::ScalarField as ark_std::UniformRand>::rand(&mut rng);
        let s = <E::ScalarField as ark_std::UniformRand>::rand(&mut rng);
        let proof = Groth16::<E, CircomReduction>::create_proof_with_reduction_and_matrices(
            &pk,
            r,
            s,
            &matrices,
            matrices.num_instance_variables,
            matrices.num_constraints,
            &witness,
        )
        .unwrap();
        let pvk = prepare_verifying_key(&pk.vk);
        assert!(Groth16::<E>::verify_with_processed_vk(&pvk, &public, &proof).unwrap());
    }

    #[test]
    fn proves_multiplier2_bn254() {
        prove_and_verify::<Bn254>("multiplier2", "multiplier2_final.zkey");
    }

    #[test]
    fn proves_multiplier2_bls12_381() {
        prove_and_verify::<Bls12_381>("multiplier2_bls", "multiplier2_bls.zkey");
    }

    #[test]
    fn proves_mux16_bn254() {
        prove_and_verify::<Bn254>("mux16", "mux16.zkey");
    }

    #[test]
    fn proves_mux16_bls12_381() {
        prove_and_verify::<Bls12_381>("mux16_bls", "mux16_bls.zkey");
    }

    /// Constrains x^(2^n) = y with y public, giving n constraints and 2 instance variables.
    #[derive(Clone)]
    struct SquaringChain<F> {
        x: F,
        n: usize,
    }

    impl<F: PrimeField> ConstraintSynthesizer<F> for SquaringChain<F> {
        fn generate_constraints(self, cs: ConstraintSystemRef<F>) -> Result<(), SynthesisError> {
            let mut value = self.x;
            let mut var = cs.new_witness_variable(|| Ok(value))?;
            for i in 1..=self.n {
                value.square_in_place();
                let next = if i == self.n {
                    cs.new_input_variable(|| Ok(value))?
                } else {
                    cs.new_witness_variable(|| Ok(value))?
                };
                cs.enforce_constraint(lc!() + var, lc!() + var, lc!() + next)?;
                var = next;
            }
            Ok(())
        }
    }

    fn native_setup_proves<E: Pairing>() {
        let mut rng = thread_rng();
        for domain in [4, 8, 16, 32, 128] {
            let x = E::ScalarField::from(3u64);
            let circuit = SquaringChain { x, n: domain - 2 };
            let y = (2..domain).fold(x, |v, _| v.square());
            let pk = Groth16::<E, CircomReduction>::generate_random_parameters_with_reduction(
                circuit.clone(),
                &mut rng,
            )
            .unwrap();
            let proof = Groth16::<E, CircomReduction>::create_random_proof_with_reduction(
                circuit, &pk, &mut rng,
            )
            .unwrap();
            let pvk = prepare_verifying_key(&pk.vk);
            assert!(
                Groth16::<E>::verify_with_processed_vk(&pvk, &[y], &proof).unwrap(),
                "domain {domain}"
            );
        }
    }

    #[test]
    fn native_setup_proves_bn254() {
        native_setup_proves::<Bn254>();
    }

    #[test]
    fn native_setup_proves_bls12_381() {
        native_setup_proves::<Bls12_381>();
    }
}
