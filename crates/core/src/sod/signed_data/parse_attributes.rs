// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::fields::{children, octets, oid, ordered, sequence, set};
use super::{CmsDigest, CmsErrorReason as Reason, MAX_CMS_ATTRIBUTE_BYTES, MAX_CMS_ATTRIBUTES};
pub(super) fn validate<'a>(
    raw: &'a [u8],
    content_type: &[u8],
    digest: CmsDigest,
    signed: bool,
    signature_algorithm: &[u8],
) -> Result<Option<&'a [u8]>, Reason> {
    if raw.len() > MAX_CMS_ATTRIBUTE_BYTES {
        return Err(Reason::Size);
    }
    let entries = children(raw, MAX_CMS_ATTRIBUTES)?;
    if !ordered(&entries) {
        return Err(Reason::AttributeOrder);
    }
    let mut identities = Vec::new();
    identities
        .try_reserve_exact(entries.len())
        .map_err(|_| Reason::Allocation)?;
    let mut content_seen = false;
    let mut message_digest = None;
    // RFC 5652 11.1–11.2 bind the encapsulated type and octets to the
    // signature. Required attributes have one instance and exactly one value.
    for entry in entries {
        let fields = sequence(entry)?;
        if fields.len() != 2 {
            return Err(Reason::Attributes);
        }
        let identity = oid(fields[0])?;
        if identities.contains(&identity) {
            return Err(Reason::DuplicateAttribute);
        }
        identities.push(identity);
        let values = set(fields[1], MAX_CMS_ATTRIBUTES)?;
        if values.is_empty() || !ordered(&values) {
            return Err(Reason::Attributes);
        }
        match identity {
            [42, 134, 72, 134, 247, 13, 1, 9, 3] => {
                if !signed || values.len() != 1 {
                    return Err(Reason::Attributes);
                }
                if oid(values[0])? != content_type {
                    return Err(Reason::AttributeContentType);
                }
                content_seen = true;
            }
            [42, 134, 72, 134, 247, 13, 1, 9, 4] => {
                if !signed || values.len() != 1 {
                    return Err(Reason::Attributes);
                }
                let bytes = octets(values[0])?;
                if bytes.len() != digest.length() {
                    return Err(Reason::DigestLength);
                }
                message_digest = Some(bytes);
            }
            [42, 134, 72, 134, 247, 13, 1, 9, 52] => {
                if !signed || values.len() != 1 {
                    return Err(Reason::Attributes);
                }
                protection(values[0], digest, signature_algorithm)?;
            }
            _ => {}
        }
    }
    if signed && (!content_seen || message_digest.is_none()) {
        return Err(Reason::MissingAttribute);
    }
    Ok(message_digest)
}

fn protection(
    value: crate::parsing::asn1::DerValue<'_>,
    digest: CmsDigest,
    signature: &[u8],
) -> Result<(), Reason> {
    use super::fields::{algorithm, is_context};
    let fields = sequence(value)?;
    if fields.len() != 2 || !is_context(fields[1], 1, true) {
        return Err(Reason::Attributes);
    }
    // RFC 6211 3.1 requires both identifiers, including parameters, to agree
    // modulo permitted encodings; NULL/absent digest parameters are equivalent.
    if CmsDigest::parse(fields[0].encoded())? != digest {
        return Err(Reason::DigestMismatch);
    }
    let mut encoded = super::owned::copy(fields[1].encoded())?;
    *encoded
        .as_mut_slice()
        .first_mut()
        .ok_or(Reason::Attributes)? = 0x30;
    let received = crate::parsing::asn1::DerValue::parse(&encoded).map_err(|_| Reason::Der)?;
    let original = crate::parsing::asn1::DerValue::parse(signature).map_err(|_| Reason::Der)?;
    if algorithm(received)?.0 != algorithm(original)?.0
        || super::CmsSignature::parse(&encoded, digest)?
            != super::CmsSignature::parse(signature, digest)?
    {
        return Err(Reason::DigestMismatch);
    }
    Ok(())
}
