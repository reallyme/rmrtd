// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_crypto::{
    prime_groups::GroupElement,
    primitives::{
        DigestAlgorithm, PrimitiveErrorReason as R, SecretBytes, digest_parts, trim_leading_zeroes,
    },
};
use secrecy::ExposeSecret;

/// ICAO 9303-11 7.1.4.1.3/.2.3: TA binds minimal unsigned DH through SHA-1,
/// or the complete field-width EC x coordinate. This is protocol compression,
/// independent of the signature and session-key digest policies.
pub(crate) fn compress_public(value: &GroupElement) -> Result<SecretBytes, R> {
    if value.group().is_elliptic_curve() {
        let x = value.agreement_secret().map_err(|_| R::Point)?;
        SecretBytes::from_slice(x.expose_secret())
    } else {
        SecretBytes::from_slice(&digest_parts(
            DigestAlgorithm::Sha1,
            &[trim_leading_zeroes(value.encoding())],
        )?)
    }
}
