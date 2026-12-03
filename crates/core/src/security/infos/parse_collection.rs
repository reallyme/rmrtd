// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    MAX_SECURITY_INFOS, MAX_SECURITY_INFOS_BYTES, SecurityInfoErrorReason as Reason,
    SecurityInfoView, SecurityProtocol,
};
use crate::parsing::asn1::DerValue;
use crate::parsing::ber_tlv::{parse_tlv_exact, parse_tlv_prefix};
pub struct SecurityInfosView<'a> {
    raw: &'a [u8],
    entries: Vec<SecurityInfoView<'a>>,
}
impl<'a> SecurityInfosView<'a> {
    pub fn parse(raw: &'a [u8]) -> Result<Self, Reason> {
        if raw.len() > MAX_SECURITY_INFOS_BYTES {
            return Err(Reason::Size);
        }
        DerValue::parse(raw).map_err(|_| Reason::Der)?;
        let set = parse_tlv_exact(raw).map_err(|_| Reason::Der)?;
        if set.tag != 0x31 {
            return Err(Reason::Structure);
        }
        let mut entries: Vec<SecurityInfoView<'a>> = Vec::new();
        let mut offset = 0;
        let mut count = 0_usize;
        while offset < set.value.len() {
            count = count.checked_add(1).ok_or(Reason::Arithmetic)?;
            if count > MAX_SECURITY_INFOS {
                return Err(Reason::Count);
            }
            let (_, length) = parse_tlv_prefix(&set.value[offset..]).map_err(|_| Reason::Der)?;
            let end = offset.checked_add(length).ok_or(Reason::Arithmetic)?;
            let entry = SecurityInfoView::parse(&set.value[offset..end])?;
            if !entries.iter().any(|e| e.raw() == entry.raw()) {
                for previous in &entries {
                    if matches!(entry.protocol(), SecurityProtocol::PaceDomain { .. })
                        && matches!(previous.protocol(), SecurityProtocol::PaceDomain { .. })
                        && entry.identifier()? == previous.identifier()?
                        && entry.required() != previous.required()
                    {
                        return Err(Reason::DuplicateIdentifier);
                    }
                    if entry.protocol() != SecurityProtocol::Unknown
                        && previous.protocol() == entry.protocol()
                        && previous.identifier()? == entry.identifier()?
                    {
                        return Err(Reason::DuplicateIdentifier);
                    }
                    if matches!(entry.protocol(), SecurityProtocol::ChipAuthenticationKey(_))
                        && matches!(
                            previous.protocol(),
                            SecurityProtocol::ChipAuthenticationKey(_)
                        )
                        && previous.identifier()? == entry.identifier()?
                    {
                        return Err(Reason::DuplicateIdentifier);
                    }
                }
                entries.try_reserve(1).map_err(|_| Reason::Allocation)?;
                entries.push(entry);
            }
            offset = end;
        }
        // Received SET ordering is preserved for hashes. Canonical output sorts
        // complete encodings separately, as required by X.690 11.6 for SET OF.
        let keys = entries
            .iter()
            .filter(|entry| matches!(entry.protocol(), SecurityProtocol::ChipAuthenticationKey(_)))
            .count();
        let explicit_count = entries
            .iter()
            .filter(|entry| matches!(entry.protocol(), SecurityProtocol::PaceDomain { .. }))
            .count();
        if explicit_count > 1 {
            for entry in &entries {
                if matches!(
                    entry.protocol(),
                    SecurityProtocol::PaceDomain { .. } | SecurityProtocol::Pace { .. }
                ) && entry.identifier()?.is_none()
                {
                    return Err(Reason::MissingParameter);
                }
            }
        }
        if keys > 1 {
            for entry in &entries {
                if matches!(
                    entry.protocol(),
                    SecurityProtocol::ChipAuthenticationKey(_)
                        | SecurityProtocol::ChipAuthentication { .. }
                ) && entry.identifier()?.is_none()
                {
                    return Err(Reason::Identifier);
                }
            }
        }
        let view = Self { raw, entries };
        view.check_present_key_agreements()?;
        Ok(view)
    }
    fn check_present_key_agreements(&self) -> Result<(), Reason> {
        for entry in &self.entries {
            if let SecurityProtocol::ChipAuthentication { agreement, .. } = entry.protocol() {
                for key in &self.entries {
                    if let SecurityProtocol::ChipAuthenticationKey(key_agreement) = key.protocol()
                        && key.identifier()? == entry.identifier()?
                        && agreement != key_agreement
                    {
                        return Err(Reason::Agreement);
                    }
                }
            }
        }
        Ok(())
    }
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }
    pub fn entries(&self) -> &[SecurityInfoView<'a>] {
        &self.entries
    }
    pub fn unknown_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.protocol() == SecurityProtocol::Unknown)
            .count()
    }
    /// X.690 11.6 orders complete SET OF encodings lexicographically. This
    /// additional schema check is distinct from bounded received-byte parsing.
    pub fn is_canonical_der(&self) -> bool {
        let Ok(root) = parse_tlv_exact(self.raw) else {
            return false;
        };
        let mut offset = 0_usize;
        let mut previous: Option<&[u8]> = None;
        while offset < root.value.len() {
            let Ok((_, length)) = parse_tlv_prefix(&root.value[offset..]) else {
                return false;
            };
            let Some(end) = offset.checked_add(length) else {
                return false;
            };
            let Some(encoded) = root.value.get(offset..end) else {
                return false;
            };
            if previous.is_some_and(|value| value > encoded) {
                return false;
            }
            previous = Some(encoded);
            offset = end;
        }
        true
    }
}
impl std::fmt::Debug for SecurityInfosView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecurityInfosView([REDACTED])")
    }
}
