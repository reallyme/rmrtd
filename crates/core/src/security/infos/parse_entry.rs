// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::fields::{bit_string, octets, oid, sequence, unsigned};
use super::{
    DomainParametersView, MAX_DIRECTORY_BYTES, MAX_SECURITY_INFO_BYTES, Mapping,
    SecurityInfoErrorReason as Reason, SecurityProtocol, StandardDomain,
};
use crate::parsing::asn1::DerValue;
pub struct FileReference {
    fid: u16,
    sfi: Option<u8>,
}
impl FileReference {
    pub fn file_id(&self) -> u16 {
        self.fid
    }
    pub fn short_file_id(&self) -> Option<u8> {
        self.sfi
    }
}
impl zeroize::ZeroizeOnDrop for FileReference {}
impl Drop for FileReference {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.fid.zeroize();
        self.sfi.zeroize();
    }
}
pub struct SecurityInfoView<'a> {
    raw: &'a [u8],
    oid: &'a [u8],
    protocol: SecurityProtocol,
    required: DerValue<'a>,
    optional: Option<DerValue<'a>>,
}
impl<'a> SecurityInfoView<'a> {
    pub fn parse(raw: &'a [u8]) -> Result<Self, Reason> {
        if raw.len() > MAX_SECURITY_INFO_BYTES {
            return Err(Reason::Size);
        }
        let fields = sequence(DerValue::parse(raw).map_err(|_| Reason::Der)?)?;
        // ICAO Doc 9303-11 9.2 defines one required and at most one optional
        // datum. Ignoring a fourth child would change the security assertion.
        if !(2..=3).contains(&fields.len()) {
            return Err(Reason::Structure);
        }
        let oid = oid(fields[0])?;
        let protocol = SecurityProtocol::from_oid(oid);
        let view = Self {
            raw,
            oid,
            protocol,
            required: fields[1],
            optional: fields.get(2).copied(),
        };
        view.validate()?;
        Ok(view)
    }
    fn validate(&self) -> Result<(), Reason> {
        match self.protocol {
            SecurityProtocol::ActiveAuthentication => {
                if self.version() != Some(1) {
                    return Err(Reason::Version);
                }
                let signature = self.active_authentication_algorithm_oid()?;
                if !signature.starts_with(&[4, 0, 127, 0, 7, 1, 1, 4, 1])
                    || signature.len() != 10
                    || !matches!(signature[9], 1..=6)
                {
                    return Err(Reason::Signature);
                }
            }
            SecurityProtocol::ChipAuthentication { .. }
            | SecurityProtocol::TerminalAuthentication => {
                if !matches!(self.version(), Some(1 | 2)) {
                    return Err(Reason::Version);
                }
                if self.protocol == SecurityProtocol::TerminalAuthentication {
                    if self.version() == Some(2) && self.optional.is_some() {
                        return Err(Reason::FileReference);
                    }
                    self.file_reference()?;
                } else {
                    self.identifier()?;
                }
            }
            SecurityProtocol::Pace {
                agreement, mapping, ..
            } => {
                if self.version() != Some(2) {
                    return Err(Reason::Version);
                }
                match self.identifier()? {
                    None if mapping == Mapping::ChipAuthentication => {
                        return Err(Reason::MissingParameter);
                    }
                    Some(id) if id < 32 => {
                        StandardDomain::from_id(id)?.check(agreement, mapping)?
                    }
                    _ => {}
                }
            }
            SecurityProtocol::PaceDomain { .. } => {
                if self.identifier()?.is_some_and(|id| id < 32) {
                    return Err(Reason::Parameter);
                }
                self.domain()?;
            }
            SecurityProtocol::ChipAuthenticationKey(_) => {
                self.identifier()?;
                let fields = sequence(self.required)?;
                if fields.len() != 2
                    || bit_string(fields[1]).is_err()
                    || fields[1].contents().first() != Some(&0)
                    || fields[1].contents().len() < 2
                    || fields[1].contents().len() > 1025
                {
                    return Err(Reason::Key);
                }
                self.domain()?;
            }
            SecurityProtocol::Directory => {
                if self.optional.is_some() || octets(self.required)?.len() > MAX_DIRECTORY_BYTES {
                    return Err(Reason::Structure);
                }
            }
            SecurityProtocol::Unknown => {}
        }
        Ok(())
    }
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }
    pub fn oid_value(&self) -> &'a [u8] {
        self.oid
    }
    pub fn protocol(&self) -> SecurityProtocol {
        self.protocol
    }
    pub fn required(&self) -> &'a [u8] {
        self.required.encoded()
    }
    #[cfg(feature = "host-crypto")]
    pub(in crate::security) fn required_contents(&self) -> &'a [u8] {
        self.required.contents()
    }
    pub(in crate::security) fn active_authentication_algorithm_oid(
        &self,
    ) -> Result<&'a [u8], Reason> {
        oid(self.optional.ok_or(Reason::Signature)?)
    }
    pub fn optional(&self) -> Option<&'a [u8]> {
        self.optional.map(DerValue::encoded)
    }
    pub fn version(&self) -> Option<u32> {
        match self.protocol {
            SecurityProtocol::ActiveAuthentication
            | SecurityProtocol::ChipAuthentication { .. }
            | SecurityProtocol::Pace { .. }
            | SecurityProtocol::TerminalAuthentication => unsigned(self.required).ok(),
            _ => None,
        }
    }
    pub fn identifier(&self) -> Result<Option<u32>, Reason> {
        match self.protocol {
            SecurityProtocol::ChipAuthentication { .. }
            | SecurityProtocol::ChipAuthenticationKey(_)
            | SecurityProtocol::Pace { .. }
            | SecurityProtocol::PaceDomain { .. } => self.optional.map(unsigned).transpose(),
            _ => Ok(None),
        }
    }
    pub fn file_reference(&self) -> Result<Option<FileReference>, Reason> {
        if self.protocol != SecurityProtocol::TerminalAuthentication {
            return Ok(None);
        }
        let Some(optional) = self.optional else {
            return Ok(None);
        };
        let fields = sequence(optional).map_err(|_| Reason::FileReference)?;
        if !(1..=2).contains(&fields.len()) {
            return Err(Reason::FileReference);
        }
        let fid = octets(fields[0]).map_err(|_| Reason::FileReference)?;
        let fid = <[u8; 2]>::try_from(fid).map_err(|_| Reason::FileReference)?;
        let sfi = fields
            .get(1)
            .map(|v| {
                let b = octets(*v).map_err(|_| Reason::FileReference)?;
                if b.len() != 1 || !(1..=30).contains(&b[0]) {
                    return Err(Reason::FileReference);
                }
                Ok(b[0])
            })
            .transpose()?;
        Ok(Some(FileReference {
            fid: u16::from_be_bytes(fid),
            sfi,
        }))
    }
    pub fn domain(&self) -> Result<Option<DomainParametersView<'a>>, Reason> {
        let algorithm = match self.protocol {
            SecurityProtocol::PaceDomain { .. } => self.required.encoded(),
            SecurityProtocol::ChipAuthenticationKey(_) => sequence(self.required)?
                .first()
                .ok_or(Reason::Structure)?
                .encoded(),
            _ => return Ok(None),
        };
        let domain = DomainParametersView::parse(
            algorithm,
            self.protocol.agreement().ok_or(Reason::Agreement)?,
        )?;
        // ICAO 9303-11 9.5.1 requires X9.42 subgroup parameters for PACE;
        // the PKCS#3 interoperability allowance in 8.5 applies to CA keys.
        if matches!(self.protocol, SecurityProtocol::PaceDomain { .. })
            && matches!(&domain, DomainParametersView::Dh(dh) if dh.q().is_none())
        {
            return Err(Reason::DomainEncoding);
        }
        Ok(Some(domain))
    }
    pub fn public_key_bits(&self) -> Result<Option<&'a [u8]>, Reason> {
        if !matches!(self.protocol, SecurityProtocol::ChipAuthenticationKey(_)) {
            return Ok(None);
        }
        let fields = sequence(self.required)?;
        Ok(Some(&fields[1].contents()[1..]))
    }
}
impl std::fmt::Debug for SecurityInfoView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecurityInfoView([REDACTED])")
    }
}
