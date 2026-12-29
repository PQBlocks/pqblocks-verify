# Trust model

Your application supplies the trust anchors, algorithm, media type, context and maximum payload length. Never accept these decisions from untrusted metadata. Key length and point checks cannot establish identity or authorization. Use distinct signing keys for different policies and revoke or rotate them outside this library.

## Input contract

| Failure | Meaning |
|---|---|
| InvalidPublicKey | Wrong key encoding or length, or a weak Ed25519 key |
| InvalidType | Empty type, space, non-ASCII or a control character |
| ContextTooLong | Raw context exceeds 255 bytes |
| InvalidPair | Missing, extra, duplicate or incorrectly sized signature slot |
| InvalidSignature | Raw signature decoding or either verification failed |
| PayloadTooLarge | Payload exceeds the inclusive configured maximum |
| Capacity | Frame length overflow or reservation failure |

All errors reject. Do not retry a rejected release under a single-key policy. Use a strict transport decoder that rejects duplicate fields, ambiguous encodings and unexpected types. No parser runs here. Both signatures must cover the same DSSEv1 pre-authentication encoding of your configured type and the payload. Verify before interpreting the payload. Preserve the verified borrow through the consuming operation.

The Ed25519 provider uses strict verification and rejects weak verification keys. Some other runtimes accept different point encodings. Test compatibility for your actual pins. ML-DSA public key import checks the raw encoding length. It cannot determine who generated a correctly sized key.

## Resources and timing

Frame construction requires a contiguous copy of the payload and type plus framing overhead. Set a realistic limit and bound transport input before decoding. For large objects, sign a small manifest and separately verify the downloaded file against its authenticated digest. The frame reservation is fallible. Other allocations in key setup and providers use ordinary Rust allocation behavior. This is not an out-of-memory guarantee.

Verification works on public data. Error paths and short-circuit verification have distinguishable timing. Limit request rates and avoid exposing detailed rejection diagnostics to untrusted clients. The production API performs no signing. Benchmark seeds are public and must never be used for real keys.
