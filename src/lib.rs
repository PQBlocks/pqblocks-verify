//! Verify raw pure ML-DSA signatures or enforce a two-key DSSEv1 release policy.
//!
//! Use [`PublicKey`] with a trusted raw public key and the signer's exact context.
//! Use [`ReleasePolicy`] when both ML-DSA and Ed25519 must authenticate a release.
//! Keys, the expected type and the size limit must come from trusted configuration.
//! This library does not parse envelopes or check freshness, certificates or file digests.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use ed25519_dalek as ed;
use ml_dsa::{KeyInit, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, VerifyingKey};
use std::{fmt, io::Write};

/// Pure ML-DSA parameter set selected by the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    /// 1,312-byte public key and 2,420-byte signature.
    MlDsa44,
    /// 1,952-byte public key and 3,309-byte signature.
    MlDsa65,
    /// 2,592-byte public key and 4,627-byte signature.
    MlDsa87,
}

/// All errors mean the caller must reject the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A key has an incorrect encoding or length, or an Ed25519 pin is weak.
    InvalidPublicKey,
    /// A type is empty or contains bytes outside visible, non-space ASCII.
    InvalidType,
    /// A pure ML-DSA context exceeds 255 bytes.
    ContextTooLong,
    /// The signatures do not form one correctly sized pair.
    InvalidPair,
    /// Signature decoding or verification failed.
    InvalidSignature,
    /// The payload exceeds the caller's limit.
    PayloadTooLarge,
    /// The DSSE frame length overflowed or its allocation failed.
    Capacity,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidPublicKey => "invalid public key",
            Self::InvalidType => "invalid payload type",
            Self::ContextTooLong => "ML-DSA context exceeds 255 bytes",
            Self::InvalidPair => "expected one Ed25519 and one ML-DSA signature",
            Self::InvalidSignature => "signature verification failed",
            Self::PayloadTooLarge => "payload exceeds configured limit",
            Self::Capacity => "cannot allocate DSSE frame",
        })
    }
}
impl std::error::Error for Error {}

enum Key {
    A(VerifyingKey<MlDsa44>),
    B(VerifyingKey<MlDsa65>),
    C(VerifyingKey<MlDsa87>),
}

/// A decoded public key with reusable RustCrypto verification precomputations.
pub struct PublicKey(Key);

impl PublicKey {
    /// Import a raw FIPS 204 public key. Key provenance is the caller's responsibility.
    pub fn new(algorithm: Algorithm, bytes: &[u8]) -> Result<Self, Error> {
        match algorithm {
            Algorithm::MlDsa44 => VerifyingKey::new_from_slice(bytes).map(Key::A),
            Algorithm::MlDsa65 => VerifyingKey::new_from_slice(bytes).map(Key::B),
            Algorithm::MlDsa87 => VerifyingKey::new_from_slice(bytes).map(Key::C),
        }
        .map(Self)
        .map_err(|_| Error::InvalidPublicKey)
    }

    fn signature_size(&self) -> usize {
        match self.0 {
            Key::A(_) => 2420,
            Key::B(_) => 3309,
            Key::C(_) => 4627,
        }
    }

    /// Verify a pure signature over the exact message, with a 0–255 byte context.
    /// Pass `b""` for an empty context. Prehashed signatures are unsupported.
    pub fn verify(&self, message: &[u8], context: &[u8], signature: &[u8]) -> Result<(), Error> {
        if context.len() > 255 {
            return Err(Error::ContextTooLong);
        }
        fn check<P: MlDsaParams>(
            key: &VerifyingKey<P>,
            message: &[u8],
            context: &[u8],
            signature: &[u8],
        ) -> Result<(), Error> {
            let sig =
                ml_dsa::Signature::try_from(signature).map_err(|_| Error::InvalidSignature)?;
            if !key.verify_with_context(message, context, &sig) {
                return Err(Error::InvalidSignature);
            }
            Ok(())
        }
        match &self.0 {
            Key::A(k) => check(k, message, context, signature),
            Key::B(k) => check(k, message, context, signature),
            Key::C(k) => check(k, message, context, signature),
        }
    }
}

/// A borrowed payload authenticated by both pins. No copy or reserialization is needed.
#[must_use = "consume the authenticated bytes through payload()"]
pub struct VerifiedArtifact<'a>(&'a [u8]);

impl<'a> VerifiedArtifact<'a> {
    /// Return exactly the bytes checked by [`ReleasePolicy::verify`].
    pub fn payload(&self) -> &'a [u8] {
        self.0
    }
}

/// Detached DSSEv1 verification with two pinned keys and a fixed expected payload type.
pub struct ReleasePolicy {
    pq: PublicKey,
    ed: ed::VerifyingKey,
    media_type: String,
    max_payload: usize,
}

impl ReleasePolicy {
    /// Import raw ML-DSA and Ed25519 keys, an expected visible ASCII type (no
    /// spaces), and an inclusive payload limit in bytes. Do not trust envelope key IDs.
    pub fn new(
        algorithm: Algorithm,
        ml_dsa: &[u8],
        ed25519: &[u8],
        media_type: &str,
        max_payload: usize,
    ) -> Result<Self, Error> {
        if media_type.is_empty() || !media_type.bytes().all(|c| c.is_ascii_graphic()) {
            return Err(Error::InvalidType);
        }
        let ed =
            ed::VerifyingKey::from_bytes(ed25519.try_into().map_err(|_| Error::InvalidPublicKey)?)
                .map_err(|_| Error::InvalidPublicKey)?;
        if ed.is_weak() {
            return Err(Error::InvalidPublicKey);
        }
        Ok(Self {
            pq: PublicKey::new(algorithm, ml_dsa)?,
            ed,
            media_type: media_type.to_owned(),
            max_payload,
        })
    }

    /// Require exactly two detached signatures in either order. Both cover the
    /// DSSEv1 frame of the configured type and this payload, with empty context.
    /// Compare any envelope type with your configured type before calling.
    /// Rejection never retries a weaker policy.
    pub fn verify<'a>(
        &self,
        payload: &'a [u8],
        signatures: &[&[u8]],
    ) -> Result<VerifiedArtifact<'a>, Error> {
        if payload.len() > self.max_payload {
            return Err(Error::PayloadTooLarge);
        }
        let &[a, b] = signatures else {
            return Err(Error::InvalidPair);
        };
        let (short, long) = if a.len() == ed::SIGNATURE_LENGTH {
            (a, b)
        } else {
            (b, a)
        };
        if long.len() != self.pq.signature_size() {
            return Err(Error::InvalidPair);
        }
        let sig = ed::Signature::from_slice(short).map_err(|_| Error::InvalidPair)?;
        let frame = frame(&self.media_type, payload)?;
        self.ed
            .verify_strict(&frame, &sig)
            .map_err(|_| Error::InvalidSignature)?;
        self.pq.verify(&frame, b"", long)?;
        Ok(VerifiedArtifact(payload))
    }
}

fn frame(typ: &str, payload: &[u8]) -> Result<Vec<u8>, Error> {
    // Six prefix bytes, four spaces and two decimal lengths (at most 20 digits each).
    let n = typ
        .len()
        .checked_add(payload.len())
        .and_then(|n| n.checked_add(50))
        .ok_or(Error::Capacity)?;
    let mut out = Vec::new();
    out.try_reserve_exact(n).map_err(|_| Error::Capacity)?;
    write!(out, "DSSEv1 {} {} {} ", typ.len(), typ, payload.len()).map_err(|_| Error::Capacity)?;
    out.extend_from_slice(payload);
    Ok(out)
}
