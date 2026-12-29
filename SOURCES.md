# Sources and attribution

| Source | Use |
|---|---|
| [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), Table 2 and Algorithm 3 | Key and signature sizes, pure ML-DSA verification and context |
| [NIST ACVP sample set](tests/nist/NOTICE.md) | Public external pure verification cases, source revision, selection and licensing |
| [RFC 8032 §5.1.7](https://www.rfc-editor.org/rfc/rfc8032#section-5.1.7) | Ed25519 verification background |
| [DSSE protocol](https://github.com/dsse-lf/dsse/blob/master/protocol.md) | Byte-counted pre-authentication encoding. The exact two-signature requirement is specific to this library. |
| [RustCrypto ml-dsa 0.1.3](https://docs.rs/ml-dsa/0.1.3/ml_dsa/) | Decoded keys, signature decoding, pure context verification. Apache-2.0 OR MIT. |
| [ed25519-dalek 3.0.0](https://docs.rs/ed25519-dalek/3.0.0/ed25519_dalek/) | Weak key check and strict Ed25519 verification. BSD-3-Clause. |
| [JavaScript reference](https://github.com/PQBlocks/post-quantum-verify/tree/v0.1.0) | Detached two-key policy and reference decisions for our [interoperability corpus](tests/interop/README.md) |

The bundled JavaScript generator is an optional test tool. Neither Node.js nor the npm reference package is a dependency of the Rust library. The NIST data carries its own notice. See Cargo.lock for exact dependency checksums used during testing.
