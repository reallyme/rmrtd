// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{PaceErrorReason as Reason, PaceKeyReference};
use crate::security::{
    infos::{
        Agreement, Mapping, SecurityInfoView, SecurityProtocol, StandardDomain, SymmetricSuite,
    },
    secure_messaging::{SecureMessagingPolicy, SecureMessagingSuite},
};
use rmrtd_crypto::prime_groups::PrimeGroup;
use rmrtd_crypto::primitives::{KdfSuite, PaddingBlock};

const PACE_OID_BYTES: usize = 10;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacePolicy {
    ModernOnly,
    AllowReducedStrength,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacePasswordPolicy {
    MrzOrCan,
    BsiExtended,
}
impl PacePasswordPolicy {
    pub(super) fn check(self, reference: PaceKeyReference) -> Result<(), Reason> {
        reference.wire()?;
        if matches!(reference, PaceKeyReference::Pin | PaceKeyReference::Puk)
            && self != Self::BsiExtended
        {
            return Err(Reason::Policy);
        }
        Ok(())
    }
}
/// Selected public algorithm and standard domain. Selection does not assert
/// that EF.CardAccess, a chip, or the holder has been authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaceSuite {
    oid: [u8; PACE_OID_BYTES],
    agreement: Agreement,
    mapping: Mapping,
    cipher: SymmetricSuite,
    domain: StandardDomain,
    policy: PacePolicy,
}
impl PaceSuite {
    pub fn new(oid: &[u8], domain: StandardDomain, policy: PacePolicy) -> Result<Self, Reason> {
        let SecurityProtocol::Pace {
            agreement,
            mapping,
            suite: cipher,
        } = SecurityProtocol::from_oid(oid)
        else {
            return Err(Reason::Protocol);
        };
        domain
            .check(agreement, mapping)
            .map_err(|_| Reason::Domain)?;
        // Local profile: smaller standardized EC groups are enabled for IM
        // interoperability only. The domain registry separately enforces the
        // secp224r1 prohibition in ICAO Doc 9303-11 9.5.1 Table 12.
        let small_ec_group = agreement == Agreement::Ecdh && domain.bits() < 256;
        if small_ec_group && mapping != Mapping::Integrated {
            return Err(Reason::Domain);
        }
        if policy == PacePolicy::ModernOnly
            && (cipher == SymmetricSuite::Tdes || domain.id() == 0 || small_ec_group)
        {
            return Err(Reason::Policy);
        }
        Ok(Self {
            oid: oid.try_into().map_err(|_| Reason::Protocol)?,
            agreement,
            mapping,
            cipher,
            domain,
            policy,
        })
    }
    /// A missing identifier must be resolved from explicit application context.
    /// Conflicting identifiers never silently select a different group.
    pub fn from_info(
        info: &SecurityInfoView<'_>,
        context: Option<StandardDomain>,
        policy: PacePolicy,
    ) -> Result<Self, Reason> {
        let identifier = info.identifier().map_err(|_| Reason::Domain)?;
        let domain = match identifier {
            Some(id) => {
                let declared = StandardDomain::from_id(id).map_err(|_| Reason::Domain)?;
                if context.is_some_and(|domain| domain != declared) {
                    return Err(Reason::Domain);
                }
                declared
            }
            None => context.ok_or(Reason::Domain)?,
        };
        Self::new(info.oid_value(), domain, policy)
    }
    pub fn oid_value(&self) -> &[u8] {
        &self.oid
    }
    pub fn agreement(self) -> Agreement {
        self.agreement
    }
    pub fn mapping(self) -> Mapping {
        self.mapping
    }
    pub fn cipher(self) -> SymmetricSuite {
        self.cipher
    }
    pub fn domain(self) -> StandardDomain {
        self.domain
    }
    pub(super) fn group(self) -> Result<PrimeGroup, Reason> {
        crate::security::infos::shared_group(self.domain).map_err(|_| Reason::Domain)
    }

    pub(super) fn kdf(self) -> KdfSuite {
        match self.cipher {
            SymmetricSuite::Tdes => KdfSuite::TripleDes,
            SymmetricSuite::Aes128 => KdfSuite::Aes128,
            SymmetricSuite::Aes192 => KdfSuite::Aes192,
            SymmetricSuite::Aes256 => KdfSuite::Aes256,
        }
    }
    pub(super) fn block(self) -> PaddingBlock {
        if self.cipher == SymmetricSuite::Tdes {
            PaddingBlock::Des8
        } else {
            PaddingBlock::Aes16
        }
    }
    pub(super) fn key_len(self) -> usize {
        match self.cipher {
            SymmetricSuite::Tdes | SymmetricSuite::Aes192 => 24,
            SymmetricSuite::Aes128 => 16,
            SymmetricSuite::Aes256 => 32,
        }
    }
    pub(super) fn im_nonce_len(self) -> usize {
        match self.cipher {
            SymmetricSuite::Tdes | SymmetricSuite::Aes128 => 16,
            SymmetricSuite::Aes192 | SymmetricSuite::Aes256 => 32,
        }
    }
    pub(super) fn mapping_nonce_len(self) -> usize {
        match self.cipher {
            SymmetricSuite::Tdes | SymmetricSuite::Aes128 => 16,
            SymmetricSuite::Aes192 => 24,
            SymmetricSuite::Aes256 => 32,
        }
    }
    pub(super) fn sm(self) -> (SecureMessagingSuite, SecureMessagingPolicy) {
        let suite = match self.cipher {
            SymmetricSuite::Tdes => SecureMessagingSuite::TripleDes,
            SymmetricSuite::Aes128 => SecureMessagingSuite::Aes128,
            SymmetricSuite::Aes192 => SecureMessagingSuite::Aes192,
            SymmetricSuite::Aes256 => SecureMessagingSuite::Aes256,
        };
        let policy = match self.policy {
            PacePolicy::ModernOnly => SecureMessagingPolicy::ModernOnly,
            PacePolicy::AllowReducedStrength => SecureMessagingPolicy::AllowTripleDes,
        };
        (suite, policy)
    }
}
