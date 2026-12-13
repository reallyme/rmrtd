// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::biometric::{
    BiometricDataGroup, BiometricDataGroupView, BiometricFormat, BiometricKind, BiometricSubtype,
    FingerPosition, Side,
};
use crate::dg::encoding::LdsEncode;
use crate::errors::ModernFingerErrorReason as Modern;
use crate::errors::{DataGroupValidationError, FingerErrorReason as R};
use crate::memory::SensitiveBytes;
use crate::models::finger_record::FingerRecordView;
use crate::models::iso39794_finger::{FingerBlockKind, FingerBlockView};

pub struct Dg3ModernFingerView<'a> {
    template_index: usize,
    record: FingerBlockView<'a>,
}
impl<'a> Dg3ModernFingerView<'a> {
    pub fn template_index(&self) -> usize {
        self.template_index
    }
    pub fn record(&self) -> &FingerBlockView<'a> {
        &self.record
    }
}

pub struct Dg3View<'a> {
    container: BiometricDataGroupView<'a>,
    records: Vec<FingerRecordView<'a>>,
    iso19794_template_indices: Vec<usize>,
    modern: Vec<Dg3ModernFingerView<'a>>,
}
impl<'a> Dg3View<'a> {
    pub fn parse(raw: &'a [u8]) -> Result<Self, DataGroupValidationError> {
        let container = BiometricDataGroupView::parse(raw)?;
        if container.group().kind() != BiometricKind::Finger {
            return Err(R::Format.into());
        }
        let mut records = Vec::new();
        records
            .try_reserve_exact(container.group().templates().len())
            .map_err(|_| R::Allocation)?;
        let mut iso19794_template_indices = Vec::new();
        iso19794_template_indices
            .try_reserve_exact(container.group().templates().len())
            .map_err(|_| R::Allocation)?;
        let mut modern = Vec::new();
        modern
            .try_reserve_exact(container.group().templates().len())
            .map_err(|_| Modern::Allocation)?;
        for (index, template) in container.group().templates().iter().enumerate() {
            if template.format() == BiometricFormat::Finger39794 {
                let record = FingerBlockView::parse(FingerBlockKind::Data, template.data())?;
                {
                    let images = record.images()?;
                    // The selected DG3 interoperability profile retains one
                    // individual feature per BIT (ICAO 9303-10 4.7.3.2.3–4.7.3.2.4).
                    // General ISO multi-image/compound records remain standalone.
                    if images.len() != 1 {
                        return Err(Modern::Dg3Image.into());
                    }
                    let image = images.first().ok_or(Modern::Dg3Image)?;
                    if !image.position().is_individual_finger() {
                        return Err(Modern::Dg3Image.into());
                    }
                    let declared = template.header().subtype()?.ok_or(Modern::Subtype)?;
                    if !matches_subtype(declared, image.position().cbeff_subtype()?) {
                        return Err(Modern::Subtype.into());
                    }
                }
                modern.push(Dg3ModernFingerView {
                    template_index: index,
                    record,
                });
                continue;
            }
            if template.format() != BiometricFormat::Finger19794 {
                return Err(R::Format.into());
            }
            let record = FingerRecordView::parse(template.data())?;
            // ICAO 9303-10 4.7.3.2.3–4.7.3.2.4 requires one image per BDB.
            if record.images().len() != 1 {
                return Err(R::Dg3Image.into());
            }
            let image = record.images().first().ok_or(R::Dg3Image)?;
            let position = image.position()?;
            if !position.is_individual_finger() {
                return Err(R::Dg3Image.into());
            }
            let declared = template.header().subtype()?.ok_or(R::Subtype)?;
            if !matches_subtype(declared, position.subtype()?) {
                return Err(R::Subtype.into());
            }
            records.push(record);
            iso19794_template_indices.push(index);
        }
        Ok(Self {
            container,
            records,
            iso19794_template_indices,
            modern,
        })
    }
    pub fn raw(&self) -> &'a [u8] {
        self.container.raw()
    }
    /// First-edition FIR records only. `modern_records` exposes the modern BITs;
    /// `template_count` counts both formats, including mixed-format DG3 data.
    pub fn records(&self) -> &[FingerRecordView<'a>] {
        &self.records
    }
    /// BIT positions corresponding to the first-edition FIR records in `records`.
    pub fn iso19794_template_indices(&self) -> &[usize] {
        &self.iso19794_template_indices
    }
    pub fn modern_records(&self) -> &[Dg3ModernFingerView<'a>] {
        &self.modern
    }
    pub fn template_count(&self) -> usize {
        self.container.group().templates().len()
    }
    pub fn issuer_data(&self) -> Option<&'a [u8]> {
        self.container.issuer_data()
    }
}
fn matches_subtype(declared: BiometricSubtype, actual: BiometricSubtype) -> bool {
    match (declared, actual) {
        (
            BiometricSubtype::Finger { side, position },
            BiometricSubtype::Finger {
                side: a,
                position: b,
            },
        ) => {
            (side == Side::Unspecified || side == a)
                && (position == FingerPosition::Unspecified || position == b)
        }
        _ => false,
    }
}
/// An independent protected copy of received DG3 evidence. Cloning copies only
/// erasing received bytes; this type carries no read permission or trust decision.
#[derive(Clone)]
pub struct Dg3Validation {
    raw: BiometricDataGroup,
}
impl Dg3Validation {
    pub fn raw(&self) -> &[u8] {
        self.raw.raw()
    }
    pub fn view(&self) -> Result<Dg3View<'_>, DataGroupValidationError> {
        Dg3View::parse(self.raw.raw())
    }
}
pub fn validate_dg3(raw: &[u8]) -> Result<Dg3Validation, DataGroupValidationError> {
    Dg3View::parse(raw)?;
    Ok(Dg3Validation {
        raw: BiometricDataGroup::parse(raw)?,
    })
}
impl zeroize::ZeroizeOnDrop for Dg3Validation {}
impl LdsEncode for Dg3Validation {
    type Error = DataGroupValidationError;
    fn encode_lds(&self) -> Result<SensitiveBytes, Self::Error> {
        self.raw.encode_lds()
    }
}
impl std::fmt::Debug for Dg3View<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Dg3View([REDACTED])")
    }
}
impl std::fmt::Debug for Dg3ModernFingerView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Dg3ModernFingerView([REDACTED])")
    }
}
impl std::fmt::Debug for Dg3Validation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Dg3Validation([REDACTED])")
    }
}
