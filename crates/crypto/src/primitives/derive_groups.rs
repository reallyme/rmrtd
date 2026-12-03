// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::PrimitiveErrorReason as Reason;
use rmrtd_types::SensitiveBytes;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupId {
    Dh1024Q160,
    Dh2048Q224,
    Dh2048Q256,
    NistP192,
    BrainpoolP192,
    NistP224,
    BrainpoolP224,
    NistP256,
    BrainpoolP256,
    BrainpoolP320,
    NistP384,
    BrainpoolP384,
    BrainpoolP512,
    NistP521,
}
impl GroupId {
    pub const ALL: [Self; 14] = [
        Self::Dh1024Q160,
        Self::Dh2048Q224,
        Self::Dh2048Q256,
        Self::NistP192,
        Self::BrainpoolP192,
        Self::NistP224,
        Self::BrainpoolP224,
        Self::NistP256,
        Self::BrainpoolP256,
        Self::BrainpoolP320,
        Self::NistP384,
        Self::BrainpoolP384,
        Self::BrainpoolP512,
        Self::NistP521,
    ];
    pub fn id(self) -> u8 {
        match self {
            Self::Dh1024Q160 => 0,
            Self::Dh2048Q224 => 1,
            Self::Dh2048Q256 => 2,
            Self::NistP192 => 8,
            Self::BrainpoolP192 => 9,
            Self::NistP224 => 10,
            Self::BrainpoolP224 => 11,
            Self::NistP256 => 12,
            Self::BrainpoolP256 => 13,
            Self::BrainpoolP320 => 14,
            Self::NistP384 => 15,
            Self::BrainpoolP384 => 16,
            Self::BrainpoolP512 => 17,
            Self::NistP521 => 18,
        }
    }
    pub fn is_dh(self) -> bool {
        matches!(self, Self::Dh1024Q160 | Self::Dh2048Q224 | Self::Dh2048Q256)
    }
}
impl TryFrom<u8> for GroupId {
    type Error = Reason;
    fn try_from(id: u8) -> Result<Self, Reason> {
        Self::ALL
            .into_iter()
            .find(|group| group.id() == id)
            .ok_or(Reason::Domain)
    }
}
pub enum DomainParameters {
    Dh {
        p: SensitiveBytes,
        g: SensitiveBytes,
        q: SensitiveBytes,
    },
    Ec {
        p: SensitiveBytes,
        a: SensitiveBytes,
        b: SensitiveBytes,
        generator: SensitiveBytes,
        order: SensitiveBytes,
        cofactor: SensitiveBytes,
    },
}
impl DomainParameters {
    pub fn prime(&self) -> &[u8] {
        match self {
            Self::Dh { p, .. } | Self::Ec { p, .. } => p,
        }
    }
    pub fn order(&self) -> &[u8] {
        match self {
            Self::Dh { q, .. } => q,
            Self::Ec { order, .. } => order,
        }
    }
}
impl zeroize::ZeroizeOnDrop for DomainParameters {}
impl std::fmt::Debug for DomainParameters {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DomainParameters([REDACTED])")
    }
}
/// A trusted backend owns arithmetic. Format parsing alone never establishes
/// mathematical group membership. Public arithmetic methods do not accept
/// protocol secrets; secret agreement requires a dedicated audited backend.
pub trait GroupProvider {
    fn parameters(&self, group: GroupId) -> Result<DomainParameters, Reason>;
    fn validate_public_key(&self, group: GroupId, raw: &[u8]) -> Result<(), Reason>;
    fn reduce_public_field(&self, group: GroupId, raw: &[u8]) -> Result<SensitiveBytes, Reason>;
    fn ec_add(&self, group: GroupId, lhs: &[u8], rhs: &[u8]) -> Result<SensitiveBytes, Reason>;
    fn ec_multiply_public(
        &self,
        group: GroupId,
        point: &[u8],
        scalar: &[u8],
    ) -> Result<SensitiveBytes, Reason>;
    fn ec_decompress(&self, group: GroupId, x: &[u8], odd: bool) -> Result<SensitiveBytes, Reason>;
}
