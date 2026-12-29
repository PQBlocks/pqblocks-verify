//! Replay one NIST example. The test file is trusted here only as a local fixture.
use pqblocks_verify::{Algorithm, Error, PublicKey};
use serde_json::Value;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cases: Vec<Value> = serde_json::from_str(include_str!("../tests/nist/sigver.json"))?;
    let v = cases.iter().find(|v| v["tcId"] == 1).unwrap();
    let decode = |field: &str| hex::decode(v[field].as_str().unwrap());
    let key = PublicKey::new(Algorithm::MlDsa44, &decode("pk")?)?;
    let mut message = decode("message")?;
    let context = decode("context")?;
    let signature = decode("signature")?;
    key.verify(&message, &context, &signature)?;
    message[0] ^= 1;
    assert_eq!(
        key.verify(&message, &context, &signature),
        Err(Error::InvalidSignature)
    );
    println!("NIST case 1 accepted. One-byte change rejected.");
    Ok(())
}
