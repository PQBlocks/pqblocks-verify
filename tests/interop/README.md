# Cross-language release fixtures

These 45 cases exercise a PQBlocks policy requiring one valid Ed25519 signature and one valid ML-DSA signature over the same [DSSEv1 pre-authentication encoding](https://github.com/dsse-lf/dsse/blob/master/protocol.md). A client supplies the expected payload type and independently trusted keys. This is a project interoperability suite. The two-signature policy is specific to PQBlocks. It does not represent general DSSE acceptance rules or NIST validation.

## Provenance

Generated on 27 December 2026 with Node.js 26.15.1, OpenSSL 4.1.1 and [Node WebCrypto](https://nodejs.org/api/webcrypto.html). The generator follows the [JavaScript release example](https://github.com/PQBlocks/post-quantum-verify/blob/013ee9e96c6d6d7a3eacf2abf10cc1c59ae6bbb6/examples/release.js). It builds its own pre-authentication encoding from byte buffers, without the verifier's framing function. The decimal type and payload lengths count bytes. Ed25519 and pure ML-DSA both sign that frame with empty context.

Each signing key is freshly generated and nonextractable. Only public keys, signatures, public payloads and test metadata are recorded. New runs reproduce the case structure and outcomes. Keys and signatures change on regeneration. For a byte-identical replay use the checked-in file.

| File | Bytes | SHA-256 |
|---|---:|---|
| `fixtures.json` | 467361 | `ea488d46f07320c30a6702e16d2cf4761501ea30a6d3a1e78d278457642c5e3b` |

Both verification entry points from the released [npm package 0.1.0](https://www.npmjs.com/package/@pqblocks/post-quantum-verify/v/0.1.0) matched 45 of 45 expected decisions. The native entry uses WebCrypto. The portable entry uses Noble 0.8.1 for ML-DSA. Both share WebCrypto for Ed25519 and the same policy implementation, so these are two execution paths with shared dependencies. Each case has an explicit expected outcome chosen before running either verifier.

## Format and coverage

The top level is a JSON array. `algorithm`, `payloadType` and `case` are strings. The raw `payload`, `publicKey` and `ed25519PublicKey` and each element of `signatures` are lowercase hex. An empty string means zero bytes. `expected` is the Boolean acceptance decision. Decode hex before verification. A negative case may produce an explicit policy error in a Rust API. Malformed fixtures, unavailable providers and runtime failures should fail the test harness.

Each ML-DSA parameter set (44, 65, 87) has 15 cases.

| Input | Count per set | Expected |
|---|---:|---|
| Binary payload, reversed signature order, empty payload | 3 | Accept |
| One altered signature, separately for each algorithm | 2 | Reject |
| One different valid public key, separately for each algorithm | 2 | Reject |
| Either signature missing, extra signature, duplicate Ed25519 | 4 | Reject |
| Same-length type substitution or payload mutation | 2 | Reject |
| One signature over unframed bytes, separately for each algorithm | 2 | Reject |

The binary payload includes zero, space, line endings and non-UTF-8 bytes. Count 9 acceptances and 36 rejections across the suite. This fixture set does not test certificate chains, JSON envelope decoding, rollback protection or trust-anchor enrollment.

## Replay or regenerate

Use Node 24.7+ with ML-DSA support. From the directory containing this file, install reference packages in a temporary directory so they remain outside the Rust dependency graph.

```sh
set -eu
work=$(mktemp -d)
npm install --prefix "$work" --ignore-scripts --no-audit --no-fund --save-exact @pqblocks/post-quantum-verify@0.1.0 @noble/post-quantum@0.8.1
reference="$work/node_modules/@pqblocks/post-quantum-verify"
node generate.mjs "$reference" fixtures.json check
node generate.mjs "$reference" "$work/new.json" generate
```

Generation checks each case before writing and verifies the serialized file again. It refuses to overwrite an existing file. Review the case identities, expected decisions, independent Rust results and digest before replacing a fixture set.
