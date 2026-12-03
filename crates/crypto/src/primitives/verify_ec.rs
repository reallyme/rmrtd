// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Shared portable EC validation; passport protocols retain their own policy.
use super::{
    DigestAlgorithm, GroupId, PrimitiveErrorReason as R, PublicKeyAlgorithm, PublicKeyInfoView,
    UnsignedIntegerView,
};
use crate::prime_groups::PrimeGroup;
use shared_crypto::ecdsa_explicit::{EcdsaCurve, EcdsaEncoding, EcdsaError, EcdsaHash, EcdsaInput};
const CURVES: [(GroupId, PrimeGroup, &[u8], EcdsaCurve); 7] = [
    (
        GroupId::NistP256,
        PrimeGroup::NistP256,
        &[42, 134, 72, 206, 61, 3, 1, 7],
        EcdsaCurve::P256,
    ),
    (
        GroupId::NistP384,
        PrimeGroup::NistP384,
        &[43, 129, 4, 0, 34],
        EcdsaCurve::P384,
    ),
    (
        GroupId::NistP521,
        PrimeGroup::NistP521,
        &[43, 129, 4, 0, 35],
        EcdsaCurve::P521,
    ),
    (
        GroupId::BrainpoolP256,
        PrimeGroup::BrainpoolP256r1,
        &[43, 36, 3, 3, 2, 8, 1, 1, 7],
        EcdsaCurve::BrainpoolP256r1,
    ),
    (
        GroupId::BrainpoolP320,
        PrimeGroup::BrainpoolP320r1,
        &[43, 36, 3, 3, 2, 8, 1, 1, 9],
        EcdsaCurve::BrainpoolP320r1,
    ),
    (
        GroupId::BrainpoolP384,
        PrimeGroup::BrainpoolP384r1,
        &[43, 36, 3, 3, 2, 8, 1, 1, 11],
        EcdsaCurve::BrainpoolP384r1,
    ),
    (
        GroupId::BrainpoolP512,
        PrimeGroup::BrainpoolP512r1,
        &[43, 36, 3, 3, 2, 8, 1, 1, 13],
        EcdsaCurve::BrainpoolP512r1,
    ),
];
/// These selectors identify public standard domains; no received key bytes are cached.
pub(crate) struct SoftwareEcKey {
    id: GroupId,
    group: PrimeGroup,
    curve: EcdsaCurve,
}
impl SoftwareEcKey {
    pub(crate) fn parse(key: &PublicKeyInfoView<'_>) -> Result<Self, R> {
        if key.algorithm() != PublicKeyAlgorithm::Ec {
            return Err(R::PublicKey);
        }
        if key.key_bits().first() != Some(&4) {
            return Err(R::Point);
        }
        let explicit = key.explicit_ec_parameters()?;
        for (id, group, oid, curve) in CURVES {
            // RFC 5480 2.1.1 identifies named domains. This local legacy-MRTD
            // profile also accepts exact standard explicit parameters; SEC 1
            // 3.2.2 still requires domain-bound mathematical point validation.
            let matched = if let Some(value) = &explicit {
                let (a, b) = group.curve_coefficients().ok_or(R::Domain)?;
                value.p == group.modulus()
                    && value.a == a
                    && value.b == b
                    && value.generator == group.standard_generator_encoding()
                    && value.order == group.order()
                    && value.cofactor.is_none_or(|v| v == [1])
            } else {
                key.named_ec_curve_oid()? == Some(oid)
            };
            if matched {
                group.element(key.key_bits()).map_err(|_| R::Point)?;
                return Ok(Self { id, group, curve });
            }
        }
        Err(R::Unsupported)
    }
    pub(crate) fn group_id(&self) -> GroupId {
        self.id
    }
    pub(crate) fn bits(&self) -> Result<u32, R> {
        u32::try_from(UnsignedIntegerView::from_octets(self.group.modulus())?.bit_length()?)
            .map_err(|_| R::Arithmetic)
    }
    pub(crate) fn verify_fixed(
        &self,
        key: &PublicKeyInfoView<'_>,
        digest: DigestAlgorithm,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), R> {
        let hash = match digest {
            DigestAlgorithm::Sha256 => EcdsaHash::Sha256,
            DigestAlgorithm::Sha384 => EcdsaHash::Sha384,
            DigestAlgorithm::Sha512 => EcdsaHash::Sha512,
            _ => return Err(R::Unsupported),
        };
        shared_crypto::ecdsa_explicit::verify(
            self.curve,
            key.key_bits(),
            EcdsaInput::Message {
                hash,
                bytes: message,
            },
            signature,
            EcdsaEncoding::FixedWidth,
        )
        .map_err(|error| match error {
            EcdsaError::PROVIDER_UNSUPPORTED_ALGORITHM
            | EcdsaError::PROVIDER_UNSUPPORTED_BACKEND
            | EcdsaError::PROVIDER_UNAVAILABLE => R::Unsupported,
            EcdsaError::PRIMITIVE_INVALID_PUBLIC_KEY => R::Point,
            EcdsaError::PRIMITIVE_INVALID_SIGNATURE
            | EcdsaError::PRIMITIVE_INVALID_ENCODING
            | EcdsaError::PRIMITIVE_INVALID_LENGTH
            | EcdsaError::PRIMITIVE_VERIFICATION_FAILED => R::Verification,
            _ => R::Provider,
        })
    }
}
