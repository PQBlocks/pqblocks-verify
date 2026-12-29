use pqblocks_verify::{Algorithm, Error, PublicKey, ReleasePolicy};
use serde_json::Value;
use std::{collections::BTreeSet, sync::LazyLock};

static NIST: LazyLock<Vec<Value>> =
    LazyLock::new(|| serde_json::from_str(include_str!("nist/sigver.json")).unwrap());
static JS: LazyLock<Vec<Value>> =
    LazyLock::new(|| serde_json::from_str(include_str!("interop/fixtures.json")).unwrap());

fn bytes(x: &Value) -> Vec<u8> {
    hex::decode(x.as_str().unwrap()).unwrap()
}
fn raw(v: &Value, a: Algorithm) -> PublicKey {
    PublicKey::new(a, &bytes(&v["pk"])).unwrap()
}
fn policy(v: &Value, a: Algorithm, max: usize) -> Result<ReleasePolicy, Error> {
    ReleasePolicy::new(
        a,
        &bytes(&v["publicKey"]),
        &bytes(&v["ed25519PublicKey"]),
        v["payloadType"].as_str().unwrap(),
        max,
    )
}
fn nist(name: &str, a: Algorithm) {
    let mut ids = BTreeSet::new();
    let mut valid = 0;
    for v in NIST.iter().filter(|v| v["parameterSet"] == name) {
        let id = v["tcId"].as_u64().unwrap();
        assert!(ids.insert(id));
        let start = std::time::Instant::now();
        let got = raw(v, a).verify(
            &bytes(&v["message"]),
            &bytes(&v["context"]),
            &bytes(&v["signature"]),
        );
        let elapsed = start.elapsed().as_nanos();
        let expected = if v["testPassed"].as_bool().unwrap() {
            Ok(())
        } else {
            Err(Error::InvalidSignature)
        };
        println!("case,NIST/{name}/{id},{expected:?},{got:?},{elapsed}");
        assert_eq!(got, expected, "tcId {id}");
        valid += usize::from(got.is_ok());
    }
    assert_eq!((ids.len(), valid), (15, 3));
}
fn dual(name: &str, a: Algorithm) {
    let mut ids = BTreeSet::new();
    let mut valid = 0;
    for v in JS.iter().filter(|v| v["algorithm"] == name) {
        let id = v["case"].as_str().unwrap();
        assert!(ids.insert(id));
        let body = bytes(&v["payload"]);
        let signatures: Vec<_> = v["signatures"]
            .as_array()
            .unwrap()
            .iter()
            .map(bytes)
            .collect();
        let refs: Vec<_> = signatures.iter().map(Vec::as_slice).collect();
        let start = std::time::Instant::now();
        let got = policy(v, a, body.len()).unwrap().verify(&body, &refs);
        let elapsed = start.elapsed().as_nanos();
        let expected = if v["expected"].as_bool().unwrap() {
            None
        } else if matches!(
            id.split_once('/').unwrap().1,
            "stripped-ed25519" | "stripped-ml-dsa" | "extra-signature" | "duplicate-ed25519"
        ) {
            Some(Error::InvalidPair)
        } else {
            Some(Error::InvalidSignature)
        };
        let actual = got.as_ref().map(|_| ()).map_err(|&e| e);
        let expected = expected.map_or(Ok(()), Err);
        println!("case,JS/{id},{expected:?},{actual:?},{elapsed}");
        assert_eq!(actual, expected, "{id}");
        if let Ok(verified) = got {
            assert!(std::ptr::eq(verified.payload(), body.as_slice()));
            valid += 1;
        }
    }
    assert_eq!((ids.len(), valid), (15, 3));
}

macro_rules! suite {
    ($module:ident,$name:literal,$alg:expr) => {
        mod $module {
            use super::*;
            const ALG: Algorithm = $alg;
            fn valid_raw() -> &'static Value {
                NIST.iter()
                    .find(|x| x["parameterSet"] == $name && x["testPassed"] == true)
                    .unwrap()
            }
            fn valid_dual() -> &'static Value {
                JS.iter()
                    .find(|x| x["case"] == concat!($name, "/binary"))
                    .unwrap()
            }
            #[test]
            fn nist_external_pure() {
                nist($name, ALG)
            }
            #[test]
            fn javascript_interop() {
                dual($name, ALG)
            }
            #[test]
            fn key_lengths_are_exact() {
                let mut pk = bytes(&valid_raw()["pk"]);
                let n = pk.len();
                pk.push(0);
                for len in [0, n - 1, n + 1] {
                    assert!(matches!(
                        PublicKey::new(ALG, &pk[..len]),
                        Err(Error::InvalidPublicKey)
                    ))
                }
            }
            #[test]
            fn context_boundary() {
                let v = valid_raw();
                let pk = raw(v, ALG);
                let sig = bytes(&v["signature"]);
                let msg = bytes(&v["message"]);
                assert_eq!(pk.verify(&msg, &[0; 256], &sig), Err(Error::ContextTooLong));
                assert_eq!(
                    pk.verify(&msg, &[0; 255], &sig),
                    Err(Error::InvalidSignature)
                );
                let mut ctx = bytes(&v["context"]);
                ctx[0] ^= 1;
                assert_eq!(pk.verify(&msg, &ctx, &sig), Err(Error::InvalidSignature));
            }
            #[test]
            fn raw_length_and_mutation() {
                let v = valid_raw();
                let pk = raw(v, ALG);
                let ctx = bytes(&v["context"]);
                let msg = bytes(&v["message"]);
                let mut sig = bytes(&v["signature"]);
                let n = sig.len();
                sig[0] ^= 1;
                sig.push(0);
                for len in [0, 1, n - 1, n, n + 1] {
                    assert_eq!(
                        pk.verify(&msg, &ctx, &sig[..len]),
                        Err(Error::InvalidSignature)
                    )
                }
            }
            #[test]
            fn type_syntax() {
                let v = valid_dual();
                for typ in ["", "a b", "\n", "a\0b", "é", "type\u{7f}"] {
                    assert!(matches!(
                        ReleasePolicy::new(
                            ALG,
                            &bytes(&v["publicKey"]),
                            &bytes(&v["ed25519PublicKey"]),
                            typ,
                            1
                        ),
                        Err(Error::InvalidType)
                    ));
                }
            }
            #[test]
            fn malformed_ed_pins() {
                let v = valid_dual();
                for ed in [&[0; 31][..], &[0; 32], &[0; 33]] {
                    assert!(matches!(
                        ReleasePolicy::new(ALG, &bytes(&v["publicKey"]), ed, "a", 1),
                        Err(Error::InvalidPublicKey)
                    ));
                }
            }
            #[test]
            fn size_limit() {
                let v = valid_dual();
                let body = bytes(&v["payload"]);
                let pq = bytes(&v["signatures"][0]);
                let ed = bytes(&v["signatures"][1]);
                let p = policy(v, ALG, body.len() - 1).unwrap();
                assert!(matches!(
                    p.verify(&body, &[&pq, &ed]),
                    Err(Error::PayloadTooLarge)
                ));
            }
            #[test]
            fn malformed_pairs() {
                let v = valid_dual();
                let p = policy(v, ALG, 1024).unwrap();
                let pq = bytes(&v["signatures"][0]);
                let ed = bytes(&v["signatures"][1]);
                let body = bytes(&v["payload"]);
                for pair in [
                    &[][..],
                    &[pq.as_slice(), &pq],
                    &[ed.as_slice(), &ed],
                    &[&pq[1..], &ed],
                    &[&ed[..63], &pq],
                ] {
                    assert!(matches!(p.verify(&body, pair), Err(Error::InvalidPair)));
                }
            }
        }
    };
}
suite!(ml44, "ML-DSA-44", Algorithm::MlDsa44);
suite!(ml65, "ML-DSA-65", Algorithm::MlDsa65);
suite!(ml87, "ML-DSA-87", Algorithm::MlDsa87);
#[test]
fn corpus_sizes() {
    assert_eq!((NIST.len(), JS.len()), (45, 45))
}

#[test]
fn errors_have_distinct_public_messages() {
    use Error::*;
    let errors = [
        InvalidPublicKey,
        InvalidType,
        ContextTooLong,
        InvalidPair,
        InvalidSignature,
        PayloadTooLarge,
        Capacity,
    ];
    let strings: BTreeSet<_> = errors.iter().map(ToString::to_string).collect();
    assert_eq!(strings.len(), errors.len());
    assert!(strings.iter().all(|s| !s.is_empty()));
}
