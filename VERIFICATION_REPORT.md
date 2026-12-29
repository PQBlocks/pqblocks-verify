# Verification report

Local developer preview, 28 December 2026. On Linux x86-64 with Rust 1.97.1, all 29 integration tests passed twice in debug and once in release. The tests iterate over 90 fixed decisions. Repeated runs do not increase that denominator.

| Corpus | Cases per parameter set | Accepted | InvalidPair | InvalidSignature |
|---|---:|---:|---:|---:|
| NIST external pure verification | 15 | 3 | 0 | 12 |
| Node detached release profile | 15 | 3 | 4 | 8 |

Each row applies separately to ML-DSA-44, ML-DSA-65 and ML-DSA-87. Across all sets, 18 expected accepts and 72 expected rejects matched. No cases were skipped. The raw vectors cover a selection of NIST groups. NIST does not specify this dual-signature policy.

LLVM coverage for src/lib.rs measured 108 of 108 instrumented lines, 11 of 11 functions and 173 of 179 regions. Branch coverage was unavailable. Dependencies were outside this measurement. Both examples, formatting, Clippy, rustdoc and cargo-deny checks succeeded locally. Advisory results can change.

See [evidence](EVIDENCE.md), [reproduction steps](TESTING.md) and [trust boundaries](SECURITY_NOTES.md). This sample cannot establish correctness for every input, compliance, audit status or cross-platform compatibility.

The 30 December 2026 preview revision adds per-case output and contributor documentation. Verification code and corpus bytes are unchanged. See [Testing](TESTING.md) for the command, individual case identifiers and timing scope.
