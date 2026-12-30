# PQBlocks Verify

[![crates.io](https://img.shields.io/crates/v/pqblocks-verify.svg)](https://crates.io/crates/pqblocks-verify)
[![API docs](https://docs.rs/pqblocks-verify/badge.svg)](https://docs.rs/pqblocks-verify/)
[![Rust checks](https://github.com/PQBlocks/pqblocks-verify/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/PQBlocks/pqblocks-verify/actions/workflows/ci.yml)
[![License](https://img.shields.io/crates/l/pqblocks-verify.svg)](https://github.com/PQBlocks/pqblocks-verify/blob/main/LICENSE)
[![Developer preview](https://img.shields.io/badge/status-developer%20preview-475569)](https://github.com/PQBlocks/pqblocks-verify/blob/main/VERIFICATION_REPORT.md)

Maintained by [PQBlocks](https://pqblocks.org/).

A Rust library for clients that verify raw ML-DSA signatures or require **both Ed25519 and ML-DSA** on the same release. Import trusted keys once. On success, the release API returns a borrow of the exact bytes it checked.

Developer preview 0.1.0 · Apache-2.0 · Tested on Linux x86-64 with Rust 1.97.1

[Crate](https://crates.io/crates/pqblocks-verify) · [API documentation](https://docs.rs/pqblocks-verify) · [Source](https://github.com/PQBlocks/pqblocks-verify)

## Installation

Add the crate to your Cargo.toml.

```toml
[dependencies]
pqblocks-verify = "0.1.0"
```

## Quickstart

Run these examples in the crate directory. They use bundled public fixtures and require no key generation.

```sh
cargo run --locked --example raw
cargo run --locked --example release
```

The [raw example](examples/raw.rs) accepts a NIST message and rejects a one-byte change. The [release example](examples/release.rs) accepts signatures from Node WebCrypto in reversed order, then rejects the same payload with one signature missing.

## API reference

| Entry point | Contract |
| --- | --- |
| `PublicKey::new` | Import a trusted raw key for one ML-DSA parameter set. |
| `PublicKey::verify` | Check a message, context and raw signature. Success returns `Ok(())`. |
| `ReleasePolicy::new` | Configure both trusted public keys, the expected media type and a payload byte limit. |
| `ReleasePolicy::verify` | Require exactly two signatures in either order over the same DSSEv1 frame. |
| `VerifiedArtifact::payload` | Borrow the authenticated bytes for application checks. |

## Verify a release

Provision the two raw keys and your expected media type out of band. Construct the policy once at startup. Check any declared envelope type against that configured type before passing the detached bytes to the library.

```rust
use pqblocks_verify::{Algorithm, Error, ReleasePolicy};

fn updater(ml_dsa_pin: &[u8], ed25519_pin: &[u8]) -> Result<ReleasePolicy, Error> {
    ReleasePolicy::new(
        Algorithm::MlDsa65, ml_dsa_pin, ed25519_pin,
        "application/vnd.example.release.v1", 65_536,
    )
}

fn accept<'a>(
    policy: &ReleasePolicy, manifest: &'a [u8], signatures: &[&[u8]],
) -> Result<&'a [u8], Error> {
    Ok(policy.verify(manifest, signatures)?.payload())
}
```

Keep the manifest bytes unchanged until verification completes. Then enforce product, version, expiry and artifact digest checks on the verified content. A valid signature alone cannot prevent rollback.

## Verify a raw message

```rust
use pqblocks_verify::{Algorithm, Error, PublicKey};

fn verify(pin: &[u8], bytes: &[u8], signature: &[u8]) -> Result<(), Error> {
    let key = PublicKey::new(Algorithm::MlDsa65, pin)?;
    key.verify(bytes, b"", signature)
}
```

Use the exact context supplied by the signer. An empty context is different from a context containing one zero byte. Both APIs use pure ML-DSA. They do not accept prehashed signatures.

| Parameter | Raw public key | Raw signature |
|---|---:|---:|
| ML-DSA-44 | 1,312 B | 2,420 B |
| ML-DSA-65 | 1,952 B | 3,309 B |
| ML-DSA-87 | 2,592 B | 4,627 B |
| Ed25519, release only | 32 B | 64 B |

## How the release policy works

```mermaid
flowchart LR
    Pins["Trusted keys and type"] --> Policy["Reusable policy"]
    Payload["Exact payload bytes"] --> Bounds["Check size and signature pair"]
    Policy --> Bounds
    Bounds --> Frame["DSSEv1 pre-authentication encoding"]
    Frame --> Ed["Strict Ed25519"]
    Ed -->|passes| PQ["Pure ML-DSA"]
    PQ -->|passes| Body["Verified payload borrow"]
    Bounds -->|fails| Reject["Reject"]
    Ed -->|fails| Reject
    PQ -->|fails| Reject
```

```mermaid
sequenceDiagram
    participant App as Release client
    participant P as Release policy
    participant E as Ed25519
    participant M as ML-DSA
    App->>P: Payload and detached signatures
    alt Missing, extra or incorrectly sized signatures
        P-->>App: InvalidPair
    else Complete pair within limits
        P->>E: Verify framed bytes
        alt Ed25519 fails
            P-->>App: InvalidSignature
        else Ed25519 passes
            P->>M: Verify identical bytes with empty context
            M-->>P: Decision
            P-->>App: VerifiedArtifact or InvalidSignature
        end
    end
```

This detached profile interoperates with [PQBlocks Post-Quantum Verify for JavaScript](https://github.com/PQBlocks/post-quantum-verify) on the [tested cases](tests/interop/README.md). It requires one signature from each scheme. Generic DSSE envelopes can follow other policies. No JSON parser, online key lookup or automatic fallback is involved.

## Evidence and limits

[Testing](TESTING.md) · [Verification report](VERIFICATION_REPORT.md) · [Benchmarks](BENCHMARKS.md) · [Sources](SOURCES.md) · [Use cases](USE_CASES.md) · [Security notes](SECURITY_NOTES.md) · [Reporting](SECURITY.md)

The library delegates cryptographic operations to RustCrypto and ed25519-dalek. No independent security audit or formal validation is claimed.
