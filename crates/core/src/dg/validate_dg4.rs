// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::biometric::{
    BiometricDataGroup, BiometricDataGroupView, BiometricFormat, BiometricKind, BiometricSubtype,
};
use crate::dg::encoding::LdsEncode;
use crate::errors::ModernIrisErrorReason as Modern;
use crate::errors::{DataGroupValidationError, IrisErrorReason as R};
use crate::memory::SensitiveBytes;
use crate::models::iris_record::{IrisCoordinates, IrisRecordView};
use crate::models::iso39794_iris::{IrisBlockKind, IrisBlockView};

pub struct Dg4ModernIrisView<'a> {
    template_index: usize,
    record: IrisBlockView<'a>,
}
impl<'a> Dg4ModernIrisView<'a> {
    pub fn template_index(&self) -> usize {
        self.template_index
    }
    pub fn record(&self) -> &IrisBlockView<'a> {
        &self.record
    }
}

pub struct Dg4View<'a> {
    container: BiometricDataGroupView<'a>,
    records: Vec<IrisRecordView<'a>>,
    iso19794_template_indices: Vec<usize>,
    modern: Vec<Dg4ModernIrisView<'a>>,
}
impl<'a> Dg4View<'a> {
    pub fn parse(raw: &'a [u8]) -> Result<Self, DataGroupValidationError> {
        let container = BiometricDataGroupView::parse(raw)?;
        if container.group().kind() != BiometricKind::Iris {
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
            if template.format() == BiometricFormat::Iris39794 {
                let record = IrisBlockView::parse(IrisBlockKind::Data, template.data())?;
                {
                    let images = record.images()?;
                    let first = images.first().ok_or(Modern::Dg4Eye)?;
                    let eye = first.eye()?;
                    // ICAO 9303-10 4.7.4.2.4 stores each feature in its own BIT
                    // and requires the position when known. Multiple representations
                    // must therefore describe the same eye. Unspecified multi-image
                    // identity is rejected under local ambiguity policy.
                    if images.len() > 1 && eye == crate::dg::biometric::Side::Unspecified {
                        return Err(Modern::Dg4Eye.into());
                    }
                    for image in &images {
                        if image.eye() != Ok(eye) {
                            return Err(Modern::Dg4Eye.into());
                        }
                    }
                    if template.header().subtype()?.ok_or(Modern::Subtype)?
                        != BiometricSubtype::Iris(eye)
                    {
                        return Err(Modern::Subtype.into());
                    }
                }
                modern.push(Dg4ModernIrisView {
                    template_index: index,
                    record,
                });
                continue;
            }
            let coordinates = match template.format() {
                BiometricFormat::Iris19794 => IrisCoordinates::Rectilinear,
                BiometricFormat::Iris19794Polar => IrisCoordinates::Polar,
                _ => return Err(R::Format.into()),
            };
            let record = IrisRecordView::parse(template.data(), coordinates)?;
            // ICAO 9303-10 4.7.4.2.4 stores each eye in an individual BIT.
            if record.eyes().len() != 1 {
                return Err(R::Dg4Feature.into());
            }
            let actual = record.cbeff_subtype()?;
            match template.header().subtype()?.ok_or(R::Subtype)? {
                // ICAO 9303-10 4.7.4.2.4 also requires the position in CBEFF
                // when it is available; a known IIR eye cannot be omitted here.
                BiometricSubtype::Iris(side) if side == actual => {}
                _ => return Err(R::Subtype.into()),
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
    /// First-edition IIR records only; modern records retain their own BIT positions.
    pub fn records(&self) -> &[IrisRecordView<'a>] {
        &self.records
    }
    pub fn iso19794_template_indices(&self) -> &[usize] {
        &self.iso19794_template_indices
    }
    pub fn modern_records(&self) -> &[Dg4ModernIrisView<'a>] {
        &self.modern
    }
    pub fn template_count(&self) -> usize {
        self.container.group().templates().len()
    }
    pub fn issuer_data(&self) -> Option<&'a [u8]> {
        self.container.issuer_data()
    }
}
/// Cloning makes an independent erasing copy of received evidence, with no
/// attached access authorization, authentication, matching or trust decision.
#[derive(Clone)]
pub struct Dg4Validation {
    raw: BiometricDataGroup,
}
impl Dg4Validation {
    pub fn raw(&self) -> &[u8] {
        self.raw.raw()
    }
    pub fn view(&self) -> Result<Dg4View<'_>, DataGroupValidationError> {
        Dg4View::parse(self.raw.raw())
    }
}
pub fn validate_dg4(raw: &[u8]) -> Result<Dg4Validation, DataGroupValidationError> {
    Dg4View::parse(raw)?;
    Ok(Dg4Validation {
        raw: BiometricDataGroup::parse(raw)?,
    })
}
impl zeroize::ZeroizeOnDrop for Dg4Validation {}
impl LdsEncode for Dg4Validation {
    type Error = DataGroupValidationError;
    fn encode_lds(&self) -> Result<SensitiveBytes, Self::Error> {
        self.raw.encode_lds()
    }
}
impl std::fmt::Debug for Dg4View<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Dg4View([REDACTED])")
    }
}
impl std::fmt::Debug for Dg4Validation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Dg4Validation([REDACTED])")
    }
}
impl std::fmt::Debug for Dg4ModernIrisView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Dg4ModernIrisView([REDACTED])")
    }
}
