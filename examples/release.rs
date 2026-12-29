//! Test pins are loaded from a bundled public fixture, never from a network envelope.
use pqblocks_verify::{Algorithm, Error, ReleasePolicy};
use serde_json::Value;
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cases: Vec<Value> = serde_json::from_str(include_str!("../tests/interop/fixtures.json"))?;
    let v = cases
        .iter()
        .find(|v| v["case"] == "ML-DSA-65/binary")
        .unwrap();
    let bytes = |value: &Value| hex::decode(value.as_str().unwrap());
    let policy = ReleasePolicy::new(
        Algorithm::MlDsa65,
        &bytes(&v["publicKey"])?,
        &bytes(&v["ed25519PublicKey"])?,
        "application/vnd.pqblocks.release.v1+bin",
        65_536,
    )?;
    let body = bytes(&v["payload"])?;
    let pq = bytes(&v["signatures"][0])?;
    let ed = bytes(&v["signatures"][1])?;
    let accepted = policy.verify(&body, &[&ed, &pq])?;
    println!(
        "Verified {} bytes with both keys.",
        accepted.payload().len()
    );
    assert!(matches!(
        policy.verify(&body, &[&pq]),
        Err(Error::InvalidPair)
    ));
    println!("Missing Ed25519 signature rejected.");
    Ok(())
}
