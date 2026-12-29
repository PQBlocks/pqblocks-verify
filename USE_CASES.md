# Choosing an API

## Desktop updater

Use a ReleasePolicy for a versioned manifest. Pin keys and payload type in the trusted update client. Check any transport type separately. Use the verified borrow to read the release channel, expiration, monotonic version and artifact digest. Verify the exact bytes that will be installed. Reject an intact but old release.

## CI release approval

Load trusted keys from protected configuration outside the proposed change. Verify a bounded signed statement before running scripts from the artifact. Require the expected project identity and commit in the statement. Fail the job if either signature is absent. Do not use an unsigned key ID to choose authorization.

## Signed document reader

Use PublicKey when the document format specifies one pure ML-DSA signature. Supply its exact context and verify the original bytes before line-ending conversion or Unicode normalization. Reuse the decoded key across documents from the same authorized signer.

For certificate chains, timestamp policy, threshold signatures or transparency proofs, use a separate implementation of that protocol.
