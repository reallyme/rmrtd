// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::SecurityInfoErrorReason as Reason;
// These enums are public algorithm vocabulary. Holder-specific received values
// stay in borrowed views or erasing owners; no key material is copied into them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Agreement {
    Dh,
    Ecdh,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mapping {
    Generic,
    Integrated,
    ChipAuthentication,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymmetricSuite {
    Tdes,
    Aes128,
    Aes192,
    Aes256,
}
impl SymmetricSuite {
    pub fn key_bits(self) -> u16 {
        match self {
            Self::Tdes | Self::Aes128 => 128,
            Self::Aes192 => 192,
            Self::Aes256 => 256,
        }
    }
    pub fn sha256_kdf(self) -> bool {
        matches!(self, Self::Aes192 | Self::Aes256)
    }
    fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Tdes),
            2 => Some(Self::Aes128),
            3 => Some(Self::Aes192),
            4 => Some(Self::Aes256),
            _ => None,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityProtocol {
    ActiveAuthentication,
    ChipAuthentication {
        agreement: Agreement,
        suite: SymmetricSuite,
    },
    ChipAuthenticationKey(Agreement),
    Pace {
        agreement: Agreement,
        mapping: Mapping,
        suite: SymmetricSuite,
    },
    PaceDomain {
        agreement: Agreement,
        mapping: Mapping,
    },
    TerminalAuthentication,
    Directory,
    Unknown,
}
impl SecurityProtocol {
    pub fn from_oid(value: &[u8]) -> Self {
        if value == [0x67, 0x81, 8, 1, 1, 5] {
            return Self::ActiveAuthentication;
        }
        if value == [0x67, 0x81, 8, 1, 1, 13] {
            return Self::Directory;
        }
        if !value.starts_with(&[4, 0, 127, 0, 7, 2, 2]) {
            return Self::Unknown;
        }
        match value.get(7..) {
            Some([2]) => Self::TerminalAuthentication,
            Some([1, kind @ (1 | 2)]) => Self::ChipAuthenticationKey(if *kind == 1 {
                Agreement::Dh
            } else {
                Agreement::Ecdh
            }),
            Some([3, kind @ (1 | 2), suite]) => match SymmetricSuite::from_code(*suite) {
                Some(suite) => Self::ChipAuthentication {
                    agreement: if *kind == 1 {
                        Agreement::Dh
                    } else {
                        Agreement::Ecdh
                    },
                    suite,
                },
                None => Self::Unknown,
            },
            Some([4, branch]) => match pace_branch(*branch) {
                Some((agreement, mapping)) => Self::PaceDomain { agreement, mapping },
                None => Self::Unknown,
            },
            Some([4, branch, suite]) => {
                match (pace_branch(*branch), SymmetricSuite::from_code(*suite)) {
                    (Some((agreement, mapping)), Some(suite))
                        if !(mapping == Mapping::ChipAuthentication
                            && suite == SymmetricSuite::Tdes) =>
                    {
                        Self::Pace {
                            agreement,
                            mapping,
                            suite,
                        }
                    }
                    _ => Self::Unknown,
                }
            }
            _ => Self::Unknown,
        }
    }
    pub fn agreement(self) -> Option<Agreement> {
        match self {
            Self::ChipAuthentication { agreement, .. }
            | Self::ChipAuthenticationKey(agreement)
            | Self::Pace { agreement, .. }
            | Self::PaceDomain { agreement, .. } => Some(agreement),
            _ => None,
        }
    }
    pub fn suite(self) -> Option<SymmetricSuite> {
        match self {
            Self::ChipAuthentication { suite, .. } | Self::Pace { suite, .. } => Some(suite),
            _ => None,
        }
    }
}
fn pace_branch(branch: u8) -> Option<(Agreement, Mapping)> {
    match branch {
        1 => Some((Agreement::Dh, Mapping::Generic)),
        2 => Some((Agreement::Ecdh, Mapping::Generic)),
        3 => Some((Agreement::Dh, Mapping::Integrated)),
        4 => Some((Agreement::Ecdh, Mapping::Integrated)),
        6 => Some((Agreement::Ecdh, Mapping::ChipAuthentication)),
        _ => None,
    }
}
/// Public standardized parameter identifier, independent of deployment strength policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StandardDomain(u8);
impl StandardDomain {
    pub const ALL: [Self; 14] = [
        Self(0),
        Self(1),
        Self(2),
        Self(8),
        Self(9),
        Self(10),
        Self(11),
        Self(12),
        Self(13),
        Self(14),
        Self(15),
        Self(16),
        Self(17),
        Self(18),
    ];
    pub fn from_id(id: u32) -> Result<Self, Reason> {
        match id {
            0..=2 | 8..=18 => Ok(Self(u8::try_from(id).map_err(|_| Reason::Parameter)?)),
            _ => Err(Reason::Parameter),
        }
    }
    pub fn id(self) -> u8 {
        self.0
    }
    pub fn agreement(self) -> Agreement {
        if self.0 <= 2 {
            Agreement::Dh
        } else {
            Agreement::Ecdh
        }
    }
    pub fn bits(self) -> u16 {
        match self.0 {
            0 => 1024,
            1 | 2 => 2048,
            8 | 9 => 192,
            10 | 11 => 224,
            12 | 13 => 256,
            14 => 320,
            15 | 16 => 384,
            17 => 512,
            18 => 521,
            _ => 0,
        }
    }
    pub fn check(self, agreement: Agreement, mapping: Mapping) -> Result<(), Reason> {
        if self.agreement() != agreement {
            return Err(Reason::Agreement);
        }
        // ICAO Doc 9303-11 9.5.1 Table 12 excludes secp224r1 from IM.
        if self.0 == 10 && mapping == Mapping::Integrated {
            return Err(Reason::Parameter);
        }
        Ok(())
    }
}
