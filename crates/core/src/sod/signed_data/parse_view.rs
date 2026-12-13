// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::fields::{
    children, explicit, integer, is_context, octets, oid, ordered, sequence, set, tag,
};
use super::{
    CmsDigest, CmsErrorReason as Reason, CmsSignature, MAX_CMS_BYTES, MAX_CMS_CERTIFICATE_BYTES,
    MAX_CMS_CERTIFICATES, MAX_CMS_CONTENT_BYTES, MAX_CMS_SIGNATURE_BYTES,
};
use crate::parsing::asn1::DerValue;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmsContentType {
    Sod,
    LegacySod,
    LegacySdu,
    CardSecurity,
}
impl CmsContentType {
    pub fn oid(self) -> &'static str {
        match self {
            Self::Sod => "2.23.136.1.1.1",
            Self::LegacySod => "1.3.27.1.1.1",
            Self::LegacySdu => "1.2.528.1.1006.1.20.1",
            Self::CardSecurity => "0.4.0.127.0.7.3.2.1",
        }
    }
    fn parse(value: &[u8]) -> Result<Self, Reason> {
        match value {
            [103, 129, 8, 1, 1, 1] => Ok(Self::Sod),
            [43, 27, 1, 1, 1] => Ok(Self::LegacySod),
            [42, 132, 16, 1, 135, 110, 1, 20, 1] => Ok(Self::LegacySdu),
            [4, 0, 127, 0, 7, 3, 2, 1] => Ok(Self::CardSecurity),
            _ => Err(Reason::ContentType),
        }
    }
}
pub enum SignerIdentifierView<'a> {
    IssuerAndSerial { issuer: &'a [u8], serial: &'a [u8] },
    SubjectKeyIdentifier(&'a [u8]),
}
pub struct SignedDataView<'a> {
    raw: &'a [u8],
    content: &'a [u8],
    kind: CmsContentType,
    digest: CmsDigest,
    signature_algorithm: CmsSignature,
    signature_algorithm_der: &'a [u8],
    signed_attributes: &'a [u8],
    message_digest: &'a [u8],
    signature: &'a [u8],
    certificates: Vec<&'a [u8]>,
    certificate: &'a [u8],
    sid: SignerIdentifierView<'a>,
    unsigned_attributes: Option<&'a [u8]>,
    crls: Option<&'a [u8]>,
}
impl<'a> SignedDataView<'a> {
    pub fn parse(raw: &'a [u8]) -> Result<Self, Reason> {
        if raw.len() > MAX_CMS_BYTES {
            return Err(Reason::Size);
        }
        let ci = sequence(DerValue::parse(raw).map_err(|_| Reason::Der)?)?;
        if ci.len() != 2 || oid(ci[0])? != [42, 134, 72, 134, 247, 13, 1, 7, 2] {
            return Err(Reason::ContentType);
        }
        let sd = sequence(explicit(ci[1], 0)?)?;
        if !(5..=6).contains(&sd.len()) {
            return Err(Reason::Structure);
        }
        // ICAO Doc 9303-10 4.6.2.2 selects SignedData v3 and embedded content.
        if integer(sd[0])? != 3 {
            return Err(Reason::Version);
        }
        let digests = set(sd[1], 1)?;
        if digests.len() != 1 {
            return Err(Reason::DigestAlgorithm);
        }
        let digest = CmsDigest::parse(digests[0].encoded())?;
        let eci = sequence(sd[2])?;
        if eci.len() != 2 {
            return Err(Reason::Structure);
        }
        let content_oid = oid(eci[0])?;
        let kind = CmsContentType::parse(content_oid)?;
        let content = octets(explicit(eci[1], 0)?)?;
        if content.is_empty() || content.len() > MAX_CMS_CONTENT_BYTES {
            return Err(Reason::Size);
        }
        if !is_context(sd[3], 0, true) {
            return Err(Reason::Certificates);
        }
        let certs = children(sd[3].contents(), MAX_CMS_CERTIFICATES)?;
        if !ordered(&certs) {
            return Err(Reason::Der);
        }
        if certs.is_empty() {
            return Err(Reason::Certificates);
        }
        let mut certificates = Vec::new();
        certificates
            .try_reserve_exact(certs.len())
            .map_err(|_| Reason::Allocation)?;
        for certificate in certs {
            if !tag(certificate, 16, true)
                || certificate.encoded().len() > MAX_CMS_CERTIFICATE_BYTES
            {
                return Err(Reason::Certificates);
            }
            certificates.push(certificate.encoded());
        }
        let (crls, signer_set) = if sd.len() == 6 {
            if !is_context(sd[4], 1, true) {
                return Err(Reason::Structure);
            }
            let crls = children(sd[4].contents(), MAX_CMS_CERTIFICATES)?;
            if crls.iter().any(|crl| !tag(*crl, 16, true)) {
                return Err(Reason::Structure);
            }
            (Some(sd[4].encoded()), sd[5])
        } else {
            (None, sd[4])
        };
        let signers = set(signer_set, 2)?;
        if signers.len() != 1 {
            return Err(Reason::SignerCount);
        }
        let si = sequence(signers[0])?;
        if !(6..=7).contains(&si.len()) {
            return Err(Reason::Structure);
        }
        let sid = if tag(si[1], 16, true) {
            if integer(si[0])? != 1 {
                return Err(Reason::Version);
            }
            let fields = sequence(si[1])?;
            if fields.len() != 2 || !tag(fields[0], 16, true) || !tag(fields[1], 2, false) {
                return Err(Reason::SignerIdentifier);
            }
            let serial = fields[1].contents();
            if serial.is_empty() || serial.len() > 32 || serial[0] & 128 != 0 {
                return Err(Reason::SignerIdentifier);
            }
            SignerIdentifierView::IssuerAndSerial {
                issuer: fields[0].encoded(),
                serial,
            }
        } else if is_context(si[1], 0, false) {
            if integer(si[0])? != 3 {
                return Err(Reason::Version);
            }
            if si[1].contents().is_empty() || si[1].contents().len() > 64 {
                return Err(Reason::SignerIdentifier);
            }
            SignerIdentifierView::SubjectKeyIdentifier(si[1].contents())
        } else {
            return Err(Reason::SignerIdentifier);
        };
        if CmsDigest::parse(si[2].encoded())? != digest {
            return Err(Reason::DigestMismatch);
        }
        if !is_context(si[3], 0, true) {
            return Err(Reason::MissingAttribute);
        }
        let signed_attributes = si[3].encoded();
        let message_digest = super::attributes::validate(
            si[3].contents(),
            content_oid,
            digest,
            true,
            si[4].encoded(),
        )?
        .ok_or(Reason::MissingAttribute)?;
        let signature_algorithm = CmsSignature::parse(si[4].encoded(), digest)?;
        let signature = octets(si[5])?;
        if signature.is_empty() || signature.len() > MAX_CMS_SIGNATURE_BYTES {
            return Err(Reason::Size);
        }
        let unsigned_attributes = if let Some(attributes) = si.get(6) {
            if !is_context(*attributes, 1, true) {
                return Err(Reason::Attributes);
            }
            super::attributes::validate(
                attributes.contents(),
                content_oid,
                digest,
                false,
                si[4].encoded(),
            )?;
            Some(attributes.encoded())
        } else {
            None
        };
        let certificate = super::certificate::select(&certificates, &sid)?;
        Ok(Self {
            raw,
            content,
            kind,
            digest,
            signature_algorithm,
            signature_algorithm_der: si[4].encoded(),
            signed_attributes,
            message_digest,
            signature,
            certificates,
            certificate,
            sid,
            unsigned_attributes,
            crls,
        })
    }
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }
    pub fn content(&self) -> &'a [u8] {
        self.content
    }
    pub fn content_type(&self) -> CmsContentType {
        self.kind
    }
    pub fn digest(&self) -> CmsDigest {
        self.digest
    }
    pub fn signature_algorithm(&self) -> CmsSignature {
        self.signature_algorithm
    }
    pub fn signature_algorithm_der(&self) -> &'a [u8] {
        self.signature_algorithm_der
    }
    pub fn signed_attributes_received(&self) -> &'a [u8] {
        self.signed_attributes
    }
    pub fn message_digest(&self) -> &'a [u8] {
        self.message_digest
    }
    pub fn signature(&self) -> &'a [u8] {
        self.signature
    }
    pub fn certificates(&self) -> &[&'a [u8]] {
        &self.certificates
    }
    pub fn signer_certificate(&self) -> &'a [u8] {
        self.certificate
    }
    pub fn signer_identifier(&self) -> &SignerIdentifierView<'a> {
        &self.sid
    }
    pub fn unsigned_attributes(&self) -> Option<&'a [u8]> {
        self.unsigned_attributes
    }
    pub fn crls(&self) -> Option<&'a [u8]> {
        self.crls
    }
    pub fn signed_attributes_der(&self) -> Result<crate::memory::SensitiveBytes, Reason> {
        let mut encoded = super::owned::copy(self.signed_attributes)?;
        let first = encoded
            .as_mut_slice()
            .first_mut()
            .ok_or(Reason::Attributes)?;
        *first = 0x31;
        Ok(encoded)
    }
}
impl std::fmt::Debug for SignedDataView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SignedDataView([REDACTED])")
    }
}
impl std::fmt::Debug for SignerIdentifierView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SignerIdentifierView([REDACTED])")
    }
}
