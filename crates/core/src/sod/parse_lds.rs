// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::signed_data::fields::{integer, octets, sequence, tag};
use super::signed_data::{CmsDigest, CmsErrorReason as Reason};
use crate::dg::com_version::{LdsVersion, UnicodeVersion};
use crate::memory::SensitiveBytes;
use crate::parsing::asn1::DerValue;
pub(crate) const MAX_LDS_SECURITY_OBJECT_BYTES: usize = 16 * 1024;
pub struct DataGroupDigestView<'a> {
    number: u8,
    digest: &'a [u8],
}
impl<'a> DataGroupDigestView<'a> {
    pub fn number(&self) -> u8 {
        self.number
    }
    pub fn digest(&self) -> &'a [u8] {
        self.digest
    }
}
pub struct LdsSecurityObjectView<'a> {
    raw: &'a [u8],
    version: u8,
    algorithm: CmsDigest,
    hashes: Vec<DataGroupDigestView<'a>>,
    versions: Option<(LdsVersion, UnicodeVersion)>,
}
impl<'a> LdsSecurityObjectView<'a> {
    pub fn parse(raw: &'a [u8]) -> Result<Self, Reason> {
        if raw.len() > MAX_LDS_SECURITY_OBJECT_BYTES {
            return Err(Reason::Size);
        }
        let fields = sequence(DerValue::parse(raw).map_err(|_| Reason::Der)?)?;
        if !(3..=4).contains(&fields.len()) {
            return Err(Reason::LdsStructure);
        }
        let version = integer(fields[0])?;
        if version > 1 {
            return Err(Reason::LdsVersion);
        }
        let algorithm = CmsDigest::parse(fields[1].encoded())?;
        let entries = sequence(fields[2])?;
        if !(2..=16).contains(&entries.len()) {
            return Err(Reason::Inventory);
        }
        let mut hashes: Vec<DataGroupDigestView<'a>> = Vec::new();
        hashes
            .try_reserve_exact(entries.len())
            .map_err(|_| Reason::Allocation)?;
        // ICAO Doc 9303-10 4.6.2.3 binds unique DG1–DG16 identifiers to
        // algorithm-sized hashes and requires version information for V1.
        for entry in entries {
            let fields = sequence(entry)?;
            if fields.len() != 2 {
                return Err(Reason::LdsStructure);
            }
            let number = u8::try_from(integer(fields[0])?).map_err(|_| Reason::Inventory)?;
            if !(1..=16).contains(&number) {
                return Err(Reason::Inventory);
            }
            if hashes.iter().any(|h| h.number == number) {
                return Err(Reason::DuplicateDataGroup);
            }
            let digest = octets(fields[1])?;
            if digest.len() != algorithm.length() {
                return Err(Reason::DigestLength);
            }
            hashes.push(DataGroupDigestView { number, digest });
        }
        let versions = if let Some(version_info) = fields.get(3) {
            let values = sequence(*version_info)?;
            if values.len() != 2 || values.iter().any(|v| !tag(*v, 19, false)) {
                return Err(Reason::LdsVersion);
            }
            Some((
                LdsVersion::parse(values[0].contents()).map_err(|_| Reason::LdsVersion)?,
                UnicodeVersion::parse(values[1].contents()).map_err(|_| Reason::LdsVersion)?,
            ))
        } else {
            None
        };
        if (version == 1) != versions.is_some() {
            return Err(Reason::LdsVersion);
        }
        Ok(Self {
            raw,
            version: u8::try_from(version).map_err(|_| Reason::LdsVersion)?,
            algorithm,
            hashes,
            versions,
        })
    }
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }
    pub fn version(&self) -> u8 {
        self.version
    }
    pub fn algorithm(&self) -> CmsDigest {
        self.algorithm
    }
    pub fn hashes(&self) -> &[DataGroupDigestView<'a>] {
        &self.hashes
    }
    pub fn versions(&self) -> Option<(LdsVersion, UnicodeVersion)> {
        self.versions
    }
    pub fn verify_data_groups(&self, groups: &[(u8, &[u8])]) -> Result<(), Reason> {
        let mut seen = [false; 16];
        for (number, raw) in groups {
            let index = usize::from(number.checked_sub(1).ok_or(Reason::Inventory)?);
            let slot = seen.get_mut(index).ok_or(Reason::Inventory)?;
            if *slot {
                return Err(Reason::DuplicateDataGroup);
            }
            *slot = true;
            let expected = self
                .hashes
                .iter()
                .find(|hash| hash.number == *number)
                .ok_or(Reason::Inventory)?;
            let actual =
                crate::dg::hash::compute_data_group_digest_for_oid(self.algorithm.oid(), raw)
                    .map_err(|_| Reason::DigestAlgorithm)?;
            if !rmrtd_crypto::ct_eq(expected.digest, &actual) {
                return Err(Reason::DataGroupDigest);
            }
        }
        Ok(())
    }
}
#[derive(Clone)]
pub struct LdsSecurityObject {
    raw: SensitiveBytes,
}
impl LdsSecurityObject {
    pub fn parse(raw: &[u8]) -> Result<Self, Reason> {
        LdsSecurityObjectView::parse(raw)?;
        Ok(Self {
            raw: super::signed_data::owned::copy(raw)?,
        })
    }
    pub fn view(&self) -> Result<LdsSecurityObjectView<'_>, Reason> {
        LdsSecurityObjectView::parse(&self.raw)
    }
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }
}
impl crate::dg::encoding::LdsEncode for LdsSecurityObject {
    type Error = Reason;
    fn encode_lds(&self) -> Result<SensitiveBytes, Reason> {
        self.view()?;
        super::signed_data::owned::copy(&self.raw)
    }
}
impl zeroize::ZeroizeOnDrop for LdsSecurityObject {}
impl std::fmt::Debug for LdsSecurityObject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LdsSecurityObject([REDACTED])")
    }
}
impl std::fmt::Debug for LdsSecurityObjectView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LdsSecurityObjectView([REDACTED])")
    }
}
