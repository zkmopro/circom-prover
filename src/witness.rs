use num::{BigInt, BigUint};
use std::{collections::HashMap, thread::JoinHandle};

#[cfg(feature = "rustwitness")]
use std::str::FromStr;

#[cfg(any(feature = "witnesscalc", feature = "circom-witnesscalc"))]
use witnesscalc_adapter::parse_witness_to_bigints;

type RustWitnessWtnsFn = fn(HashMap<String, Vec<BigInt>>) -> Vec<BigInt>;
type WitnesscalcWtnsFn = fn(&str) -> anyhow::Result<Vec<u8>>;
type CircomWitnessCalcWtnsFn = fn(&str) -> anyhow::Result<Vec<u8>>;

#[derive(Debug, Clone, Copy)]
pub enum WitnessFn {
    WitnessCalc(WitnesscalcWtnsFn),
    RustWitness(RustWitnessWtnsFn),
    CircomWitnessCalc(CircomWitnessCalcWtnsFn),
}

#[macro_export]
#[cfg(feature = "circom-witnesscalc")]
macro_rules! graph {
    ($name:ident, $path:expr) => {
        $crate::__macro_deps::paste::paste! {
            static [<$name:upper _GRAPH_DATA>]: &[u8] = include_bytes!($path);

            pub fn [<$name _witness>](json_input: &str) -> Result<Vec<u8>, $crate::__macro_deps::anyhow::Error> {
                $crate::__macro_deps::circom_witnesscalc::calc_witness(json_input, [<$name:upper _GRAPH_DATA>])
                    .map_err(|e| $crate::__macro_deps::anyhow::anyhow!("{}", e))
            }
        }
    };
}

fn check_backend(witness_fn: WitnessFn) -> anyhow::Result<()> {
    match witness_fn {
        #[cfg(feature = "witnesscalc")]
        WitnessFn::WitnessCalc(_) => Ok(()),
        #[cfg(feature = "rustwitness")]
        WitnessFn::RustWitness(_) => Ok(()),
        #[cfg(feature = "circom-witnesscalc")]
        WitnessFn::CircomWitnessCalc(_) => Ok(()),
        #[allow(unreachable_patterns)]
        _ => anyhow::bail!("witness backend is not enabled"),
    }
}

#[allow(unused_variables)]
fn compute_witness(witness_fn: WitnessFn, json_input_str: &str) -> anyhow::Result<Vec<BigUint>> {
    let witness: Vec<BigInt> = match witness_fn {
        #[cfg(feature = "witnesscalc")]
        WitnessFn::WitnessCalc(wit_fn) => parse_witness_to_bigints(&wit_fn(json_input_str)?)?,
        #[cfg(feature = "rustwitness")]
        WitnessFn::RustWitness(wit_fn) => wit_fn(parse_rust_witness_inputs(json_input_str)?),
        #[cfg(feature = "circom-witnesscalc")]
        WitnessFn::CircomWitnessCalc(wit_fn) => parse_witness_to_bigints(&wit_fn(json_input_str)?)?,
        #[allow(unreachable_patterns)]
        _ => anyhow::bail!("witness backend is not enabled"),
    };
    witness
        .into_iter()
        .enumerate()
        .map(|(i, w)| {
            w.to_biguint()
                .ok_or_else(|| anyhow::anyhow!("witness value {i} is negative"))
        })
        .collect()
}

#[cfg(feature = "rustwitness")]
fn parse_rust_witness_inputs(json_str: &str) -> anyhow::Result<HashMap<String, Vec<BigInt>>> {
    let serde_json::Value::Object(map) = serde_json::from_str(json_str)? else {
        anyhow::bail!("inputs must be a JSON object");
    };
    map.into_iter()
        .map(|(key, val)| {
            let mut ints = Vec::new();
            flatten_input(&key, &val, &mut ints)?;
            Ok((key, ints))
        })
        .collect()
}

/// Accepts the input forms snarkjs does: integers, decimal strings and nested arrays of them.
#[cfg(feature = "rustwitness")]
fn flatten_input(key: &str, val: &serde_json::Value, out: &mut Vec<BigInt>) -> anyhow::Result<()> {
    use serde_json::Value;

    let int = match val {
        Value::Array(items) => {
            return items
                .iter()
                .try_for_each(|item| flatten_input(key, item, out));
        }
        Value::String(s) => BigInt::from_str(s).ok(),
        // Numbers beyond 64 bits lose precision in JSON, so those must be strings.
        Value::Number(n) => n
            .as_u64()
            .map(BigInt::from)
            .or_else(|| n.as_i64().map(BigInt::from)),
        _ => None,
    };
    let i = out.len();
    out.push(int.ok_or_else(|| anyhow::anyhow!("input {key:?}[{i}] is not an integer"))?);
    Ok(())
}

/// Starts the witness calculation on a thread. Fails up front if the backend is disabled.
pub(crate) fn spawn_witness(
    witness_fn: WitnessFn,
    json_input_str: String,
) -> anyhow::Result<JoinHandle<anyhow::Result<Vec<BigUint>>>> {
    check_backend(witness_fn)?;
    Ok(std::thread::spawn(move || {
        compute_witness(witness_fn, &json_input_str)
    }))
}

/// Panics on a disabled backend, bad inputs or a failed calculation; `CircomProver::prove`
/// reports those as errors instead.
pub fn generate_witness(witness_fn: WitnessFn, json_input_str: String) -> JoinHandle<Vec<BigUint>> {
    check_backend(witness_fn).unwrap();
    std::thread::spawn(move || compute_witness(witness_fn, &json_input_str).unwrap())
}

#[cfg(feature = "rustwitness")]
pub fn json_to_hashmap(json_str: &str) -> Result<HashMap<String, Vec<String>>, serde_json::Error> {
    use serde_json::Value;

    let value: Value = serde_json::from_str(json_str)?;

    let mut hashmap = HashMap::new();

    if let Value::Object(map) = value {
        for (key, val) in map {
            if let Value::Array(arr) = val {
                let vec: Vec<String> = arr
                    .into_iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect();
                hashmap.insert(key, vec);
            }
        }
    }

    Ok(hashmap)
}
