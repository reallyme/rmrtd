// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::dg::com_version::{LdsVersion, UnicodeVersion};
use crate::memory::SensitiveBytes;
use crate::sod::signed_data::{CmsDigest, CmsErrorReason as Reason};
use zeroize::Zeroizing;
fn frame(tag: u32, raw: &[u8]) -> Result<SensitiveBytes, Reason> {
    crate::dg::encoding::encode_lds_envelope(tag, raw).map_err(|_| Reason::Size)
}
fn sequence(values: &[&[u8]]) -> Result<SensitiveBytes, Reason> {
    let length = values.iter().try_fold(0_usize, |total, value| {
        total.checked_add(value.len()).ok_or(Reason::Arithmetic)
    })?;
    if length > super::lds::MAX_LDS_SECURITY_OBJECT_BYTES {
        return Err(Reason::Size);
    }
    let mut raw = Zeroizing::new(Vec::new());
    raw.try_reserve_exact(length)
        .map_err(|_| Reason::Allocation)?;
    for value in values {
        raw.extend_from_slice(value);
    }
    frame(0x30, &raw)
}
impl super::lds::LdsSecurityObject {
    /// Construct unsigned LDS metadata. Issuer signing belongs outside the parser.
    pub fn from_hashes(
        algorithm: CmsDigest,
        hashes: &[(u8, &[u8])],
        versions: Option<(LdsVersion, UnicodeVersion)>,
    ) -> Result<Self, Reason> {
        if !(2..=16).contains(&hashes.len()) {
            return Err(Reason::Inventory);
        }
        let mut seen = [false; 16];
        let mut encoded = Vec::new();
        encoded
            .try_reserve_exact(hashes.len())
            .map_err(|_| Reason::Allocation)?;
        for (number, digest) in hashes {
            let index = usize::from(number.checked_sub(1).ok_or(Reason::Inventory)?);
            let present = seen.get_mut(index).ok_or(Reason::Inventory)?;
            if *present {
                return Err(Reason::DuplicateDataGroup);
            }
            *present = true;
            if digest.len() != algorithm.length() {
                return Err(Reason::DigestLength);
            }
            let number = frame(2, &[*number])?;
            let digest = frame(4, digest)?;
            encoded.push(sequence(&[&number, &digest])?);
        }
        let mut refs = Vec::new();
        refs.try_reserve_exact(encoded.len())
            .map_err(|_| Reason::Allocation)?;
        for value in &encoded {
            refs.push(value.as_slice());
        }
        let entries = sequence(&refs)?;
        let hash_oid: &[u8] = match algorithm {
            CmsDigest::Sha1 => &[43, 14, 3, 2, 26],
            CmsDigest::Sha224 => &[96, 134, 72, 1, 101, 3, 4, 2, 4],
            CmsDigest::Sha256 => &[96, 134, 72, 1, 101, 3, 4, 2, 1],
            CmsDigest::Sha384 => &[96, 134, 72, 1, 101, 3, 4, 2, 2],
            CmsDigest::Sha512 => &[96, 134, 72, 1, 101, 3, 4, 2, 3],
        };
        let oid = frame(6, hash_oid)?;
        let algorithm = sequence(&[&oid])?;
        let version = frame(2, &[u8::from(versions.is_some())])?;
        let raw = if let Some((lds, unicode)) = versions {
            let lds = frame(19, lds.encoded())?;
            let unicode = frame(19, unicode.encoded())?;
            let info = sequence(&[&lds, &unicode])?;
            sequence(&[&version, &algorithm, &entries, &info])?
        } else {
            sequence(&[&version, &algorithm, &entries])?
        };
        Self::parse(&raw)
    }
}
