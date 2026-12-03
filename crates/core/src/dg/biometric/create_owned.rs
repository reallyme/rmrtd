// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    BiometricDataBlockEncoder, BiometricDataGroupView, BiometricEncoding, BiometricGroupView,
    BiometricKind, BiometricTemplateView, COUNT_TAG, GROUP_TAG, HEADER_TAG, ISSUER_DATA_TAG,
    MAX_BIOMETRIC_BLOCK_BYTES, StandardBiometricHeaderView, TEMPLATE_TAG, encoding,
};
use crate::dg::encoding::{LdsEncode, encode_lds_envelope};
use crate::errors::{BiometricErrorReason as Reason, DataGroupValidationError};
use crate::memory::SensitiveBytes;
// Clones allocate independent protected owners; no sensitive fields are public.
#[derive(Clone)]
pub struct BiometricTemplate {
    raw: SensitiveBytes,
    kind: BiometricKind,
}
impl BiometricTemplate {
    pub fn parse(raw: &[u8], kind: BiometricKind) -> Result<Self, DataGroupValidationError> {
        BiometricTemplateView::parse(raw, kind)?;
        Ok(Self {
            raw: encoding::copy(raw)?,
            kind,
        })
    }
    pub fn new(
        kind: BiometricKind,
        header: &[u8],
        encoding_type: BiometricEncoding,
        data: &[u8],
    ) -> Result<Self, DataGroupValidationError> {
        let wire_length = if encoding_type == BiometricEncoding::Iso39794 {
            encoding::wrapper_length(data.len())?
        } else {
            data.len()
        };
        if wire_length > MAX_BIOMETRIC_BLOCK_BYTES {
            return Err(Reason::DataBlockTooLarge.into());
        }
        let header = StandardBiometricHeaderView::parse(header, kind)?;
        if header.format().encoding() != encoding_type {
            return Err(Reason::EncodingMismatch.into());
        }
        let header = encoding::header(&header)?;
        let header = encode_lds_envelope(HEADER_TAG, &header)?;
        let payload = match encoding_type {
            BiometricEncoding::Iso19794 => encoding::copy(data)?,
            BiometricEncoding::Iso39794 => encode_lds_envelope(HEADER_TAG, data)?,
        };
        let block = encode_lds_envelope(encoding_type.tag(), &payload)?;
        let raw = encode_lds_envelope(TEMPLATE_TAG, &encoding::join(&[&header, &block])?)?;
        BiometricTemplateView::parse(&raw, kind)?;
        Ok(Self { raw, kind })
    }
    pub fn encode_with<T: ?Sized, E: BiometricDataBlockEncoder<T>>(
        header: &[u8],
        value: &T,
        encoder: &E,
    ) -> Result<Self, DataGroupValidationError> {
        let format = encoder.format();
        let parsed = StandardBiometricHeaderView::parse(header, format.kind())?;
        if parsed.format() != format {
            return Err(Reason::EncodingMismatch.into());
        }
        let data = encoder.encode(value)?;
        Self::new(format.kind(), header, format.encoding(), &data)
    }
    pub fn view(&self) -> Result<BiometricTemplateView<'_>, DataGroupValidationError> {
        BiometricTemplateView::parse(&self.raw, self.kind)
    }
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }
    pub fn encode_normalized(&self) -> Result<SensitiveBytes, DataGroupValidationError> {
        encoding::normalized(&self.view()?)
    }
}
#[derive(Clone)]
pub struct BiometricGroup {
    raw: SensitiveBytes,
    kind: BiometricKind,
}
impl BiometricGroup {
    pub fn parse(raw: &[u8], kind: BiometricKind) -> Result<Self, DataGroupValidationError> {
        BiometricGroupView::parse(raw, kind)?;
        Ok(Self {
            raw: encoding::copy(raw)?,
            kind,
        })
    }
    pub fn new(
        kind: BiometricKind,
        templates: &[BiometricTemplate],
    ) -> Result<Self, DataGroupValidationError> {
        kind.check_count(templates.len())?;
        if templates.iter().any(|t| t.kind != kind) {
            return Err(Reason::BiometricType.into());
        }
        let mut aggregate = 0_usize;
        for template in templates {
            aggregate = aggregate
                .checked_add(template.view()?.wire_data().len())
                .ok_or(Reason::ArithmeticOverflow)?;
            if aggregate > super::MAX_AGGREGATE_BIOMETRIC_BYTES {
                return Err(Reason::AggregateTooLarge.into());
            }
        }
        let count = u8::try_from(templates.len()).map_err(|_| Reason::CountRange)?;
        let count = encode_lds_envelope(COUNT_TAG, &[count])?;
        let capacity = templates
            .len()
            .checked_add(1)
            .ok_or(Reason::ArithmeticOverflow)?;
        let mut parts = Vec::new();
        parts
            .try_reserve_exact(capacity)
            .map_err(|_| Reason::AllocationFailed)?;
        parts.push(count.as_slice());
        for template in templates {
            parts.push(template.raw());
        }
        let raw = encode_lds_envelope(GROUP_TAG, &encoding::join(&parts)?)?;
        BiometricGroupView::parse(&raw, kind)?;
        Ok(Self { raw, kind })
    }
    pub fn view(&self) -> Result<BiometricGroupView<'_>, DataGroupValidationError> {
        BiometricGroupView::parse(&self.raw, self.kind)
    }
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }
    pub fn encode_normalized(&self) -> Result<SensitiveBytes, DataGroupValidationError> {
        let view = self.view()?;
        let mut records = Vec::new();
        records
            .try_reserve_exact(view.templates().len())
            .map_err(|_| Reason::AllocationFailed)?;
        for record in view.templates() {
            records.push(BiometricTemplate {
                raw: encoding::normalized(record)?,
                kind: self.kind,
            });
        }
        Self::new(self.kind, &records).map(|group| group.raw)
    }
}
#[derive(Clone)]
pub struct BiometricDataGroup {
    raw: SensitiveBytes,
}
impl BiometricDataGroup {
    pub fn parse(raw: &[u8]) -> Result<Self, DataGroupValidationError> {
        BiometricDataGroupView::parse(raw)?;
        Ok(Self {
            raw: encoding::copy(raw)?,
        })
    }
    pub fn new(
        kind: BiometricKind,
        templates: &[BiometricTemplate],
        issuer_data: Option<&[u8]>,
    ) -> Result<Self, DataGroupValidationError> {
        if issuer_data.is_some_and(|v| v.len() > super::MAX_ISSUER_DATA_BYTES) {
            return Err(Reason::DiscretionaryTooLarge.into());
        }
        if issuer_data.is_some() && (kind == BiometricKind::Face || !templates.is_empty()) {
            return Err(Reason::DiscretionaryPlacement.into());
        }
        let group = BiometricGroup::new(kind, templates)?;
        let issuer = issuer_data
            .map(|v| encode_lds_envelope(ISSUER_DATA_TAG, v))
            .transpose()?;
        let body = match &issuer {
            Some(data) => encoding::join(&[group.raw(), data])?,
            None => encoding::copy(group.raw())?,
        };
        let raw = encode_lds_envelope(kind.data_group_tag(), &body)?;
        BiometricDataGroupView::parse(&raw)?;
        Ok(Self { raw })
    }
    pub fn view(&self) -> Result<BiometricDataGroupView<'_>, DataGroupValidationError> {
        BiometricDataGroupView::parse(&self.raw)
    }
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }
    pub fn encode_normalized(&self) -> Result<SensitiveBytes, DataGroupValidationError> {
        let view = self.view()?;
        let group = BiometricGroup::parse(view.group().raw(), view.group().kind())?;
        let group = group.encode_normalized()?;
        let issuer = view
            .issuer_data()
            .map(|v| encode_lds_envelope(ISSUER_DATA_TAG, v))
            .transpose()?;
        let body = match &issuer {
            Some(data) => encoding::join(&[&group, data])?,
            None => group,
        };
        encode_lds_envelope(view.group().kind().data_group_tag(), &body)
    }
}
macro_rules! protected_owner {
    ($name:ident) => {
        impl zeroize::ZeroizeOnDrop for $name {}
        impl LdsEncode for $name {
            type Error = DataGroupValidationError;
            fn encode_lds(&self) -> Result<SensitiveBytes, Self::Error> {
                encoding::copy(&self.raw)
            }
        }
        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($name), "([REDACTED])"))
            }
        }
    };
}
protected_owner!(BiometricTemplate);
protected_owner!(BiometricGroup);
protected_owner!(BiometricDataGroup);
