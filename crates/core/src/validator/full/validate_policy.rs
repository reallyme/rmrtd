// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{DG14_MAX_NESTING_DEPTH, MAX_SESSION_MEMORY};
use crate::errors::{DataGroupId, ErrorReason, PassportValidationError};
use crate::pace::PaceCipherAlgorithm;
use crate::parsing::ber_tlv::{parse_tlv_exact, validate_nested_tlv_der_strict};
use crate::security::{CardAccess, ChipAuthenticationInfo, SecurityInfo};

pub(super) fn enforce_session_memory_budget(
    chunks: &[&[u8]],
) -> Result<(), PassportValidationError> {
    let mut total = 0_usize;
    for chunk in chunks {
        total = total
            .checked_add(chunk.len())
            .ok_or(PassportValidationError::InvalidField {
                field: crate::errors::ValidationContext::NfcEvidence,
                reason: ErrorReason::SizeViolation,
            })?;
    }

    if total > MAX_SESSION_MEMORY {
        return Err(PassportValidationError::InvalidField {
            field: crate::errors::ValidationContext::NfcEvidence,
            reason: ErrorReason::SizeViolation,
        });
    }

    Ok(())
}

pub(super) fn enforce_dg14_strong_crypto_policy(
    dg14_bytes: &[u8],
) -> Result<(), PassportValidationError> {
    validate_nested_tlv_der_strict(dg14_bytes, DG14_MAX_NESTING_DEPTH).map_err(|source| {
        PassportValidationError::DataGroupValidation {
            group: DataGroupId::Dg14,
            source,
        }
    })?;

    let root = parse_tlv_exact(dg14_bytes).map_err(|source| {
        PassportValidationError::DataGroupValidation {
            group: DataGroupId::Dg14,
            source,
        }
    })?;
    if root.tag != 0x6E {
        return Err(PassportValidationError::DataGroupValidation {
            group: DataGroupId::Dg14,
            source: crate::errors::DataGroupValidationError::UnexpectedTag {
                expected: 0x6E,
                actual: root.tag,
            },
        });
    }

    let card_access = CardAccess::parse(root.value).map_err(|_| {
        PassportValidationError::DataGroupValidation {
            group: DataGroupId::Dg14,
            source: crate::errors::DataGroupValidationError::InvalidAsn1Value,
        }
    })?;
    for info in card_access.security_infos() {
        if security_info_uses_weak_suite(info) {
            return Err(PassportValidationError::DataGroupValidation {
                group: DataGroupId::Dg14,
                source: crate::errors::DataGroupValidationError::InvalidContent(
                    crate::errors::ValidationContext::Dg14ContainsWeak3desBasedSecurityInfoSuite,
                ),
            });
        }
    }
    Ok(())
}

pub(super) fn security_info_uses_weak_suite(info: &SecurityInfo) -> bool {
    match info {
        SecurityInfo::PaceInfo(pace_info) => {
            matches!(
                pace_info.cipher_algorithm(),
                Ok(PaceCipherAlgorithm::DesEde)
            )
        }
        SecurityInfo::ChipAuthenticationInfo(chip_info) => {
            matches!(
                ChipAuthenticationInfo::to_cipher_algorithm(chip_info.object_identifier()),
                Ok(cipher) if cipher == "DESede"
            )
        }
        SecurityInfo::ChipAuthenticationPublicKeyInfo(_)
        | SecurityInfo::PaceDomainParameterInfo(_)
        | SecurityInfo::ActiveAuthenticationInfo(_)
        | SecurityInfo::TerminalAuthenticationInfo(_)
        | SecurityInfo::EfdirInfo(_) => false,
    }
}
