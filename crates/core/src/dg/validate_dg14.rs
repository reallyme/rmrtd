// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::DataGroupValidationError;
use crate::memory::{SensitiveBytes, sensitive_bytes_from_slice_limited};
use crate::parsing::ber_tlv::{parse_tlv_exact, validate_nested_tlv_der_strict};
use crate::security::{CardAccess, SecurityInfo};
use std::fmt;

pub const DG14_TAG: u32 = 0x6E;
const MAX_DG14_PAYLOAD_LENGTH: usize = 4 * 1024;
const MAX_DG14_NESTING_DEPTH: usize = 12;

#[derive(Clone, PartialEq, Eq, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct Dg14Validation {
    payload_length: usize,
    security_info_count: usize,
    chip_authentication_public_key_info_count: usize,
    chip_authentication_info_count: usize,
    pace_info_count: usize,
    active_authentication_info_count: usize,
    terminal_authentication_info_count: usize,
    protected_security_infos_der: SensitiveBytes,
}

impl Dg14Validation {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_parts(
        payload_length: usize,
        security_info_count: usize,
        chip_authentication_public_key_info_count: usize,
        chip_authentication_info_count: usize,
        pace_info_count: usize,
        active_authentication_info_count: usize,
        terminal_authentication_info_count: usize,
        protected_security_infos_der: SensitiveBytes,
    ) -> Self {
        Self {
            payload_length,
            security_info_count,
            chip_authentication_public_key_info_count,
            chip_authentication_info_count,
            pace_info_count,
            active_authentication_info_count,
            terminal_authentication_info_count,
            protected_security_infos_der,
        }
    }

    #[must_use]
    pub fn payload_length(&self) -> usize {
        self.payload_length
    }

    #[must_use]
    pub fn security_info_count(&self) -> usize {
        self.security_info_count
    }

    #[must_use]
    pub fn chip_authentication_public_key_info_count(&self) -> usize {
        self.chip_authentication_public_key_info_count
    }

    #[must_use]
    pub fn chip_authentication_info_count(&self) -> usize {
        self.chip_authentication_info_count
    }

    #[must_use]
    pub fn pace_info_count(&self) -> usize {
        self.pace_info_count
    }

    #[must_use]
    pub fn active_authentication_info_count(&self) -> usize {
        self.active_authentication_info_count
    }

    #[must_use]
    pub fn terminal_authentication_info_count(&self) -> usize {
        self.terminal_authentication_info_count
    }

    #[must_use]
    pub fn expose_secret_protected_security_infos_der(&self) -> &SensitiveBytes {
        &self.protected_security_infos_der
    }
    pub fn security_infos_view(
        &self,
    ) -> Result<crate::security::infos::SecurityInfosView<'_>, crate::errors::SecurityInfoErrorReason>
    {
        crate::security::infos::SecurityInfosView::parse(&self.protected_security_infos_der)
    }
}

impl fmt::Debug for Dg14Validation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dg14Validation")
            .field("payload_length", &self.payload_length)
            .field("security_info_count", &self.security_info_count)
            .field(
                "chip_authentication_public_key_info_count",
                &self.chip_authentication_public_key_info_count,
            )
            .field(
                "chip_authentication_info_count",
                &self.chip_authentication_info_count,
            )
            .field("pace_info_count", &self.pace_info_count)
            .field(
                "active_authentication_info_count",
                &self.active_authentication_info_count,
            )
            .field(
                "terminal_authentication_info_count",
                &self.terminal_authentication_info_count,
            )
            .field(
                "protected_security_infos_der",
                &format_args!(
                    "[PROTECTED DG len={}]",
                    self.protected_security_infos_der.expose_secret().len()
                ),
            )
            .finish()
    }
}

pub fn validate_dg14(bytes: &[u8]) -> Result<Dg14Validation, DataGroupValidationError> {
    validate_nested_tlv_der_strict(bytes, MAX_DG14_NESTING_DEPTH)?;
    let root = parse_tlv_exact(bytes)?;
    if root.tag != DG14_TAG {
        return Err(DataGroupValidationError::UnexpectedTag {
            expected: DG14_TAG,
            actual: root.tag,
        });
    }

    if root.value.is_empty() {
        return Err(DataGroupValidationError::LengthBelowMinimum {
            field: crate::errors::ValidationContext::Dg14Payload,
            minimum: 1,
            actual: 0,
        });
    }
    if root.value.len() > MAX_DG14_PAYLOAD_LENGTH {
        return Err(DataGroupValidationError::LengthAboveMaximum {
            field: crate::errors::ValidationContext::Dg14Payload,
            maximum: MAX_DG14_PAYLOAD_LENGTH,
            actual: root.value.len(),
        });
    }

    // Reuse CardAccess-style SecurityInfo parsing to keep one shared implementation path
    // for PACE/CA/AA SecurityInfos and unknown-OID handling semantics.
    let card_access = CardAccess::parse(root.value).map_err(|error| match error {
        crate::security::CardAccessError::Validation(reason) => {
            DataGroupValidationError::SecurityInfo(reason)
        }
        _ => DataGroupValidationError::InvalidAsn1Value,
    })?;

    let mut security_info_count = 0_usize;
    let mut chip_authentication_public_key_info_count = 0_usize;
    let mut chip_authentication_info_count = 0_usize;
    let mut pace_info_count = 0_usize;
    let mut active_authentication_info_count = 0_usize;
    let mut terminal_authentication_info_count = 0_usize;

    for info in card_access.security_infos() {
        match info {
            SecurityInfo::ChipAuthenticationPublicKeyInfo(_) => {
                security_info_count = security_info_count.checked_add(1).ok_or(
                    DataGroupValidationError::ArithmeticOverflow(
                        crate::errors::ValidationContext::Dg14Payload,
                    ),
                )?;
                chip_authentication_public_key_info_count =
                    chip_authentication_public_key_info_count
                        .checked_add(1)
                        .ok_or(DataGroupValidationError::ArithmeticOverflow(
                            crate::errors::ValidationContext::Dg14Payload,
                        ))?;
            }
            SecurityInfo::ChipAuthenticationInfo(_) => {
                security_info_count = security_info_count.checked_add(1).ok_or(
                    DataGroupValidationError::ArithmeticOverflow(
                        crate::errors::ValidationContext::Dg14Payload,
                    ),
                )?;
                chip_authentication_info_count = chip_authentication_info_count
                    .checked_add(1)
                    .ok_or(DataGroupValidationError::ArithmeticOverflow(
                        crate::errors::ValidationContext::Dg14Payload,
                    ))?;
            }
            SecurityInfo::PaceInfo(_) => {
                security_info_count = security_info_count.checked_add(1).ok_or(
                    DataGroupValidationError::ArithmeticOverflow(
                        crate::errors::ValidationContext::Dg14Payload,
                    ),
                )?;
                pace_info_count = pace_info_count.checked_add(1).ok_or(
                    DataGroupValidationError::ArithmeticOverflow(
                        crate::errors::ValidationContext::Dg14Payload,
                    ),
                )?;
            }
            SecurityInfo::PaceDomainParameterInfo(_) => {
                security_info_count = security_info_count.checked_add(1).ok_or(
                    DataGroupValidationError::ArithmeticOverflow(
                        crate::errors::ValidationContext::Dg14Payload,
                    ),
                )?;
            }
            SecurityInfo::ActiveAuthenticationInfo(_) => {
                security_info_count = security_info_count.checked_add(1).ok_or(
                    DataGroupValidationError::ArithmeticOverflow(
                        crate::errors::ValidationContext::Dg14Payload,
                    ),
                )?;
                active_authentication_info_count = active_authentication_info_count
                    .checked_add(1)
                    .ok_or(DataGroupValidationError::ArithmeticOverflow(
                        crate::errors::ValidationContext::Dg14Payload,
                    ))?;
            }
            SecurityInfo::TerminalAuthenticationInfo(_) => {
                security_info_count = security_info_count.checked_add(1).ok_or(
                    DataGroupValidationError::ArithmeticOverflow(
                        crate::errors::ValidationContext::Dg14Payload,
                    ),
                )?;
                terminal_authentication_info_count = terminal_authentication_info_count
                    .checked_add(1)
                    .ok_or(DataGroupValidationError::ArithmeticOverflow(
                        crate::errors::ValidationContext::Dg14Payload,
                    ))?;
            }
            SecurityInfo::EfdirInfo(_) => {
                security_info_count = security_info_count.checked_add(1).ok_or(
                    DataGroupValidationError::ArithmeticOverflow(
                        crate::errors::ValidationContext::Dg14Payload,
                    ),
                )?;
            }
        }
    }

    Ok(Dg14Validation::from_parts(
        root.value.len(),
        security_info_count,
        chip_authentication_public_key_info_count,
        chip_authentication_info_count,
        pace_info_count,
        active_authentication_info_count,
        terminal_authentication_info_count,
        sensitive_bytes_from_slice_limited(
            root.value,
            crate::errors::ValidationContext::Dg14ProtectedSecurityInfosDer,
            MAX_DG14_PAYLOAD_LENGTH,
        )?,
    ))
}
