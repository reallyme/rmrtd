// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::CaErrorReason as R;
use crate::security::{
    infos::{Agreement, SecurityProtocol, StandardDomain, SymmetricSuite},
    secure_messaging::{SecureMessagingPolicy, SecureMessagingSuite},
};
use rmrtd_crypto::{prime_groups::PrimeGroup, primitives::KdfSuite};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaPolicy {
    ModernOnly,
    AllowReducedStrength,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaCommandMode {
    Kat,
    At,
}
/// Select from trusted transport capabilities before sending any authentication
/// command. Chaining requires explicit peer support; failures never trigger retries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaWireMode {
    Extended,
    Chained,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaSuite {
    oid: [u8; 10],
    agreement: Agreement,
    cipher: SymmetricSuite,
    domain: StandardDomain,
    mode: CaCommandMode,
    policy: CaPolicy,
}
impl CaSuite {
    pub(super) fn new(
        oid: &[u8],
        domain: StandardDomain,
        mode: CaCommandMode,
        policy: CaPolicy,
    ) -> Result<Self, R> {
        let SecurityProtocol::ChipAuthentication {
            agreement,
            suite: cipher,
        } = SecurityProtocol::from_oid(oid)
        else {
            return Err(R::Algorithm);
        };
        if domain.agreement() != agreement {
            return Err(R::Domain);
        }
        if agreement == Agreement::Ecdh && domain.bits() < 256 {
            return Err(R::Domain);
        }
        if policy == CaPolicy::ModernOnly && (cipher == SymmetricSuite::Tdes || domain.id() == 0) {
            return Err(R::Policy);
        }
        if mode == CaCommandMode::Kat && cipher != SymmetricSuite::Tdes {
            return Err(R::Policy);
        }
        Ok(Self {
            oid: oid.try_into().map_err(|_| R::Algorithm)?,
            agreement,
            cipher,
            domain,
            mode,
            policy,
        })
    }
    pub fn oid_value(&self) -> &[u8] {
        &self.oid
    }
    pub fn agreement(self) -> Agreement {
        self.agreement
    }
    pub fn cipher(self) -> SymmetricSuite {
        self.cipher
    }
    pub fn domain(self) -> StandardDomain {
        self.domain
    }
    pub fn command_mode(self) -> CaCommandMode {
        self.mode
    }
    pub(super) fn group(self) -> Result<PrimeGroup, R> {
        crate::security::infos::shared_group(self.domain).map_err(|_| R::Domain)
    }
    pub(super) fn kdf(self) -> KdfSuite {
        match self.cipher {
            SymmetricSuite::Tdes => KdfSuite::TripleDes,
            SymmetricSuite::Aes128 => KdfSuite::Aes128,
            SymmetricSuite::Aes192 => KdfSuite::Aes192,
            SymmetricSuite::Aes256 => KdfSuite::Aes256,
        }
    }
    pub(super) fn sm(self) -> (SecureMessagingSuite, SecureMessagingPolicy) {
        let suite = match self.cipher {
            SymmetricSuite::Tdes => SecureMessagingSuite::TripleDes,
            SymmetricSuite::Aes128 => SecureMessagingSuite::Aes128,
            SymmetricSuite::Aes192 => SecureMessagingSuite::Aes192,
            SymmetricSuite::Aes256 => SecureMessagingSuite::Aes256,
        };
        (
            suite,
            if self.policy == CaPolicy::AllowReducedStrength {
                SecureMessagingPolicy::AllowTripleDes
            } else {
                SecureMessagingPolicy::ModernOnly
            },
        )
    }
}
