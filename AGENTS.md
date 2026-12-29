# Contributor guide for pqblocks-verify

Keep the raw ML-DSA and detached release APIs distinct. Treat the configured keys and media type as trusted input. Do not add automatic fallback to a single signature.

When changing the framing or key policy, include a positive case and a rejection case from an independent producer. Preserve the fixture IDs and their upstream notices. Check the resulting decisions against the JavaScript implementation. Never include private signing keys in examples.

Follow [TESTING.md](TESTING.md) and run both examples from the extracted crate. Report changes in accepted inputs, error variants and allocation behavior in the changelog. Use [SECURITY.md](SECURITY.md) for confidential reports.
