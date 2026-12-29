//! Run `cargo bench --bench verify > timings.csv` for sequential, per-call observations.
//! Each method receives the same encoded signatures. Signing and output are untimed.

use ed25519_dalek as ed;
use ml_dsa::{Keypair, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signer};
use pqblocks_verify::{Algorithm, ReleasePolicy};
use std::{hint::black_box, io::Write, time::Instant};

const MEDIA_TYPE: &str = "application/vnd.pqblocks.benchmark.v1+bin";
const MAX_PAYLOAD: usize = 65_536;
const SIZES: [usize; 5] = [0, 64, 1_024, 4_096, MAX_PAYLOAD];

#[derive(Clone, Copy)]
enum Method {
    Cached,
    ImportEach,
    Direct,
}

impl Method {
    fn label(self) -> &'static str {
        match self {
            Self::Cached => "cached",
            Self::ImportEach => "import_each",
            Self::Direct => "direct",
        }
    }
}

// Each method occupies each position twice and follows each other method equally often.
use Method::{Cached, Direct, ImportEach};
const ORDERS: [[Method; 3]; 6] = [
    [Cached, ImportEach, Direct],
    [ImportEach, Direct, Cached],
    [Direct, Cached, ImportEach],
    [Direct, ImportEach, Cached],
    [ImportEach, Cached, Direct],
    [Cached, Direct, ImportEach],
];

// Build a DSSEv1 frame independently of the library. Lengths are byte counts.
fn frame(payload: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(MEDIA_TYPE.len() + payload.len() + 32);
    write!(
        bytes,
        "DSSEv1 {} {} {} ",
        MEDIA_TYPE.len(),
        MEDIA_TYPE,
        payload.len()
    )
    .unwrap();
    bytes.extend_from_slice(payload);
    bytes
}

fn measure<P: MlDsaParams>(algorithm: Algorithm, label: &str, csv: &mut Vec<u8>) {
    // Public test seeds. The signing keys exist only for fixture construction.
    let pq_signer = ml_dsa::SigningKey::<P>::from_seed(&[0x42; 32].into());
    let ed_signer = ed::SigningKey::from_bytes(&[0x24; 32]);
    let pq_key = pq_signer.verifying_key();
    let ed_key = ed_signer.verifying_key();
    let encoded = pq_key.encode();
    let import = || {
        ReleasePolicy::new(
            algorithm,
            encoded.as_slice(),
            ed_key.as_bytes(),
            MEDIA_TYPE,
            MAX_PAYLOAD,
        )
        .unwrap()
    };
    let policy = import();

    let check = |method, payload: &[u8], pair: &[&[u8]; 2]| match method {
        Cached => policy.verify(payload, pair).is_ok(),
        ImportEach => import().verify(payload, pair).is_ok(),
        Direct => {
            // Fixed order and trusted keys, with fresh signature parsing on every call.
            let frame = frame(payload);
            let Ok(ed_sig) = ed::Signature::from_slice(pair[1]) else {
                return false;
            };
            let Ok(pq_sig) = ml_dsa::Signature::<P>::try_from(pair[0]) else {
                return false;
            };
            ed_key.verify_strict(&frame, &ed_sig).is_ok()
                && pq_key.verify_with_context(&frame, b"", &pq_sig)
        }
    };

    for size in SIZES {
        let payload: Vec<u8> = (0..=255u8).cycle().take(size).collect();
        let message = frame(&payload);
        let pq = pq_signer.sign(&message).encode();
        let ed = ed_signer.sign(&message).to_bytes();
        let pair = [pq.as_slice(), ed.as_slice()];

        let mut changed = payload.clone();
        if let Some(first) = changed.first_mut() {
            *first ^= 1;
        } else {
            changed.push(0);
        }
        for method in ORDERS[0] {
            assert!(check(method, &payload, &pair));
            assert!(!check(method, &changed, &pair));
            for index in 0..2 {
                let mut bad = pair[index].to_vec();
                bad[0] ^= 1;
                let mut altered = pair;
                altered[index] = &bad;
                assert!(!check(method, &payload, &altered));
            }
        }
        for order in ORDERS {
            for method in order {
                assert!(check(method, &payload, &pair));
            }
        }
        for round in 0..60 {
            for (position, method) in ORDERS[round % ORDERS.len()].into_iter().enumerate() {
                let start = Instant::now();
                let valid = black_box(check(method, black_box(&payload), black_box(&pair)));
                let ns = start.elapsed().as_nanos();
                assert!(valid);
                writeln!(
                    csv,
                    "{label},{size},{round},{position},{},{ns}",
                    method.label()
                )
                .unwrap();
            }
        }
    }
}

fn main() {
    // Publish the CSV only after every case has completed and all assertions passed.
    let mut csv = b"algorithm,payload_bytes,round,position,backend,elapsed_ns\n".to_vec();
    measure::<MlDsa44>(Algorithm::MlDsa44, "ML-DSA-44", &mut csv);
    measure::<MlDsa65>(Algorithm::MlDsa65, "ML-DSA-65", &mut csv);
    measure::<MlDsa87>(Algorithm::MlDsa87, "ML-DSA-87", &mut csv);
    std::io::stdout().lock().write_all(&csv).unwrap();
}
