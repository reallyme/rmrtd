// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::TaErrorReason as R;
use crate::chip_authentication::{CaSuite, VerifiedCa};
use rmrtd_crypto::primitives::SecretBytes;

/// Preserved issuer/session decision from the consumed server-owned CA result.
/// The timestamp is CA's original verification time, not a new freshness claim.
///
/// ```compile_fail
/// use rmrtd_core::terminal_authentication::TaIssuerBinding;
/// fn import(raw: &[u8]) { let _: TaIssuerBinding = raw.into(); }
/// ```
///
/// ```compile_fail
/// use rmrtd_core::terminal_authentication::TaIssuerBinding;
/// fn duplicate(binding: TaIssuerBinding) { let _ = binding.clone(); }
/// ```
pub struct TaIssuerBinding {
    document: SecretBytes,
    session: SecretBytes,
    fingerprint: SecretBytes,
    suite: CaSuite,
    key_id: zeroize::Zeroizing<Option<u32>>,
    verified_at: i64,
}
impl TaIssuerBinding {
    pub(super) fn from_verified(ca: &VerifiedCa) -> Result<Self, R> {
        Ok(Self {
            document: SecretBytes::from_slice(ca.document_binding())?,
            session: SecretBytes::from_slice(ca.session_binding())?,
            fingerprint: SecretBytes::from_slice(ca.challenge_fingerprint())?,
            suite: ca.suite(),
            key_id: zeroize::Zeroizing::new(ca.key_id()),
            verified_at: ca.verified_at(),
        })
    }
    pub fn document_binding(&self) -> &[u8] {
        self.document.expose_secret()
    }
    pub fn session_binding(&self) -> &[u8] {
        self.session.expose_secret()
    }
    pub fn challenge_fingerprint(&self) -> &[u8] {
        self.fingerprint.expose_secret()
    }
    pub fn ca_suite(&self) -> CaSuite {
        self.suite
    }
    pub fn ca_key_id(&self) -> Option<u32> {
        *self.key_id
    }
    pub fn ca_verified_at(&self) -> i64 {
        self.verified_at
    }
}
impl zeroize::ZeroizeOnDrop for TaIssuerBinding {}
