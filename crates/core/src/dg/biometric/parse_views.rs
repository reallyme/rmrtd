// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    BiometricDataBlockDecoder, BiometricKind, BiometricTemplateView, COUNT_TAG, GROUP_TAG,
    ISSUER_DATA_TAG, MAX_AGGREGATE_BIOMETRIC_BYTES, MAX_BIOMETRIC_CONTAINER_BYTES,
    MAX_ISSUER_DATA_BYTES,
};
use crate::errors::{BiometricErrorReason as Reason, DataGroupValidationError};
use crate::parsing::ber_tlv::{parse_tlv_exact, parse_tlv_prefix};
pub struct BiometricGroupView<'a> {
    raw: &'a [u8],
    kind: BiometricKind,
    templates: Vec<BiometricTemplateView<'a>>,
}
impl<'a> BiometricGroupView<'a> {
    pub fn parse(raw: &'a [u8], kind: BiometricKind) -> Result<Self, DataGroupValidationError> {
        if raw.len() > MAX_BIOMETRIC_CONTAINER_BYTES {
            return Err(Reason::ContainerTooLarge.into());
        }
        let root = parse_tlv_exact(raw)?;
        if root.tag != GROUP_TAG {
            return Err(Reason::Structure.into());
        }
        let (count, width) = parse_tlv_prefix(root.value)?;
        if count.tag != COUNT_TAG {
            return Err(Reason::Structure.into());
        }
        if count.value.len() != 1 {
            return Err(Reason::CountLength.into());
        }
        let count = usize::from(count.value[0]);
        kind.check_count(count)?;
        let mut templates = Vec::new();
        templates
            .try_reserve_exact(count)
            .map_err(|_| Reason::AllocationFailed)?;
        let mut remainder = &root.value[width..];
        let mut aggregate = 0_usize;
        // Doc 9303 Part 10 tables 44/47/54 require the counter first and exactly
        // that many BITs. Never search by tag past an unconsumed or substituted DO.
        for _ in 0..count {
            if remainder.is_empty() {
                return Err(Reason::CountMismatch.into());
            }
            let (_, width) = parse_tlv_prefix(remainder)?;
            let record = BiometricTemplateView::parse(&remainder[..width], kind)?;
            aggregate = aggregate
                .checked_add(record.wire_data().len())
                .ok_or(Reason::ArithmeticOverflow)?;
            if aggregate > MAX_AGGREGATE_BIOMETRIC_BYTES {
                return Err(Reason::AggregateTooLarge.into());
            }
            templates.push(record);
            remainder = &remainder[width..];
        }
        if !remainder.is_empty() {
            return Err(Reason::CountMismatch.into());
        }
        Ok(Self {
            raw,
            kind,
            templates,
        })
    }
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }
    pub fn kind(&self) -> BiometricKind {
        self.kind
    }
    pub fn templates(&self) -> &[BiometricTemplateView<'a>] {
        &self.templates
    }
    pub fn decode_with<D: BiometricDataBlockDecoder>(
        &self,
        decoder: &D,
    ) -> Result<Vec<D::Output>, Reason> {
        let mut output = Vec::new();
        output
            .try_reserve_exact(self.templates.len())
            .map_err(|_| Reason::AllocationFailed)?;
        for (index, record) in self.templates.iter().enumerate() {
            let index = u8::try_from(index).map_err(|_| Reason::ArithmeticOverflow)?;
            output.push(record.decode_with(index, decoder)?);
        }
        Ok(output)
    }
}
pub struct BiometricDataGroupView<'a> {
    raw: &'a [u8],
    group: BiometricGroupView<'a>,
    issuer_data: Option<&'a [u8]>,
}
impl<'a> BiometricDataGroupView<'a> {
    pub fn parse(raw: &'a [u8]) -> Result<Self, DataGroupValidationError> {
        if raw.len() > MAX_BIOMETRIC_CONTAINER_BYTES {
            return Err(Reason::ContainerTooLarge.into());
        }
        let root = parse_tlv_exact(raw)?;
        let kind = BiometricKind::from_data_group_tag(root.tag)?;
        let (_, width) = parse_tlv_prefix(root.value)?;
        let group = BiometricGroupView::parse(&root.value[..width], kind)?;
        let remainder = &root.value[width..];
        let issuer_data = if remainder.is_empty() {
            None
        } else {
            // Part 10 tables 50/57 place issuer data outside the empty group.
            if kind == BiometricKind::Face || !group.templates.is_empty() {
                return Err(Reason::DiscretionaryPlacement.into());
            }
            let data = parse_tlv_exact(remainder)?;
            if data.tag != ISSUER_DATA_TAG {
                return Err(Reason::DiscretionaryPlacement.into());
            }
            if data.value.len() > MAX_ISSUER_DATA_BYTES {
                return Err(Reason::DiscretionaryTooLarge.into());
            }
            Some(data.value)
        };
        Ok(Self {
            raw,
            group,
            issuer_data,
        })
    }
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }
    pub fn group(&self) -> &BiometricGroupView<'a> {
        &self.group
    }
    pub fn issuer_data(&self) -> Option<&'a [u8]> {
        self.issuer_data
    }
}
impl std::fmt::Debug for BiometricGroupView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BiometricGroupView([REDACTED])")
    }
}
impl std::fmt::Debug for BiometricDataGroupView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BiometricDataGroupView([REDACTED])")
    }
}
