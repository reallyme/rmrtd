// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    DomainParametersView, Mapping, SecurityInfoErrorReason as Reason, SecurityInfoView,
    SecurityInfosView, SecurityProtocol, StandardDomain, SymmetricSuite,
};
/// Provider capability. No parser is allowed to substitute success for validation.
pub trait DomainValidator {
    fn validate_domain(&self, domain: &DomainParametersView<'_>) -> Result<StandardDomain, Reason>;
    fn validate_public_key(&self, domain: StandardDomain, encoded_key: &[u8])
    -> Result<(), Reason>;
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityInfoLocation {
    CardAccess,
    Dg14,
}
/// Caller security policy; these fields are not evidence received from the chip.
#[derive(Debug, Clone, Copy)]
pub struct SecurityInfoPolicy {
    pub allow_tdes: bool,
    pub allow_unknown: bool,
    pub allow_legacy_signatures: bool,
    pub require_canonical_set: bool,
    pub minimum_dh_bits: u16,
    pub minimum_ec_bits: u16,
}
impl Default for SecurityInfoPolicy {
    fn default() -> Self {
        Self {
            allow_tdes: false,
            allow_unknown: false,
            allow_legacy_signatures: false,
            require_canonical_set: true,
            minimum_dh_bits: 2048,
            minimum_ec_bits: 224,
        }
    }
}
impl SecurityInfoView<'_> {
    pub fn check_algorithms_and_key(
        &self,
        policy: SecurityInfoPolicy,
        validator: &impl DomainValidator,
    ) -> Result<(), Reason> {
        if self.protocol() == SecurityProtocol::Unknown && !policy.allow_unknown {
            return Err(Reason::UnknownProtocol);
        }
        if self.protocol().suite() == Some(SymmetricSuite::Tdes) && !policy.allow_tdes {
            return Err(Reason::AlgorithmPolicy);
        }
        if self.protocol() == SecurityProtocol::ActiveAuthentication
            && !policy.allow_legacy_signatures
        {
            let signature =
                crate::parsing::asn1::DerValue::parse(self.optional().ok_or(Reason::Signature)?)
                    .map_err(|_| Reason::Der)?;
            if matches!(signature.contents().last(), Some(1 | 6)) {
                return Err(Reason::AlgorithmPolicy);
            }
        }
        let domain = if let Some(domain) = self.domain()? {
            let id = validator.validate_domain(&domain)?;
            if let Some(key) = self.public_key_bits()? {
                validator.validate_public_key(id, key)?;
            }
            Some(id)
        } else if let SecurityProtocol::Pace {
            agreement, mapping, ..
        } = self.protocol()
        {
            match self.identifier()? {
                Some(id) if id < 32 => {
                    let domain = StandardDomain::from_id(id)?;
                    domain.check(agreement, mapping)?;
                    Some(domain)
                }
                _ => None,
            }
        } else {
            None
        };
        if let Some(domain) = domain {
            let minimum = match domain.agreement() {
                super::Agreement::Dh => policy.minimum_dh_bits,
                super::Agreement::Ecdh => policy.minimum_ec_bits,
            };
            if domain.bits() < minimum {
                return Err(Reason::AlgorithmPolicy);
            }
        }
        Ok(())
    }
}
impl SecurityInfosView<'_> {
    pub fn validate_for_use(
        &self,
        location: SecurityInfoLocation,
        policy: SecurityInfoPolicy,
        validator: &impl DomainValidator,
    ) -> Result<(), Reason> {
        for entry in self.entries() {
            entry.check_algorithms_and_key(policy, validator)?;
        }
        if policy.require_canonical_set && !self.is_canonical_der() {
            return Err(Reason::Der);
        }
        if location == SecurityInfoLocation::CardAccess
            && !self.entries().iter().any(|entry| {
                matches!(entry.protocol(), SecurityProtocol::Pace { .. })
                    && entry
                        .identifier()
                        .ok()
                        .flatten()
                        .is_some_and(|id| StandardDomain::from_id(id).is_ok())
            })
        {
            return Err(Reason::MissingParameter);
        }
        for entry in self.entries() {
            match entry.protocol() {
                SecurityProtocol::ChipAuthentication { agreement, .. }
                    if location == SecurityInfoLocation::Dg14 =>
                {
                    let keys = self.entries().iter().filter(|e| {
                        matches!(e.protocol(), SecurityProtocol::ChipAuthenticationKey(_))
                    });
                    let mut found = 0_usize;
                    for key in keys {
                        if key.identifier()? == entry.identifier()?
                            && key.protocol().agreement() == Some(agreement)
                        {
                            found = found.checked_add(1).ok_or(Reason::Arithmetic)?;
                        }
                    }
                    if found != 1 {
                        return Err(Reason::MissingReference);
                    }
                }
                SecurityProtocol::Pace {
                    agreement, mapping, ..
                } => {
                    let id = entry.identifier()?;
                    if id.is_none_or(|id| id >= 32) {
                        let mut matches = 0_usize;
                        for domain in self.entries() {
                            if let SecurityProtocol::PaceDomain {
                                agreement: a,
                                mapping: m,
                            } = domain.protocol()
                                && a == agreement
                                && m == mapping
                                && domain.identifier()? == id
                            {
                                matches = matches.checked_add(1).ok_or(Reason::Arithmetic)?;
                            }
                        }
                        if matches != 1 {
                            return Err(Reason::MissingReference);
                        }
                    }
                    if mapping == Mapping::ChipAuthentication {
                        let key = self
                            .entries()
                            .iter()
                            .find(|key| {
                                matches!(
                                    key.protocol(),
                                    SecurityProtocol::ChipAuthenticationKey(super::Agreement::Ecdh)
                                ) && key.identifier().ok().flatten() == id
                            })
                            .ok_or(Reason::MissingReference)?;
                        let key_domain =
                            validator.validate_domain(&key.domain()?.ok_or(Reason::Domain)?)?;
                        if let Some(id) = id.filter(|id| *id < 32)
                            && key_domain != StandardDomain::from_id(id)?
                        {
                            return Err(Reason::Agreement);
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
}
