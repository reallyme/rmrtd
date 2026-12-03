// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    ChoiceDomain, ChoiceView, DateTimeView, ExtendedDataView, PadMetadataView, RegistryId,
    ScoredView, VersionView,
    wire::{self, Budget, Field},
};
use crate::dg::encoding::LdsEncode;
use crate::errors::CommonBiometricErrorReason as R;
use crate::memory::SensitiveBytes;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChoiceEncoding {
    Direct,
    Extension,
}
/// Schema and encoding rules used by both parsing and validated construction.
/// ICAO TR 39794-5 section 4.1 requires an extension fallback for common
/// CHOICE values; the general ISO profile also permits the direct alternative.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommonProfile {
    Iso,
    Emrtd,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockKind {
    Version,
    Registry,
    DateTime,
    Quality,
    PadScore,
    ExtendedData,
    PadData,
    Choice(ChoiceDomain),
    RegistryList,
    QualityList,
    PadScoreList,
    ExtendedDataList,
    PadDataList,
}
pub enum CommonData<'a> {
    Version(VersionView<'a>),
    Registry(RegistryId),
    DateTime(DateTimeView<'a>),
    Quality(ScoredView<'a>),
    PadScore(ScoredView<'a>),
    ExtendedData(ExtendedDataView<'a>),
    PadData(PadMetadataView<'a>),
    Choice(ChoiceView<'a>),
    List(Vec<CommonData<'a>>),
}
pub struct CommonBlockView<'a> {
    raw: &'a [u8],
    kind: BlockKind,
    profile: CommonProfile,
    data: CommonData<'a>,
}
impl<'a> CommonBlockView<'a> {
    pub fn parse(kind: BlockKind, raw: &'a [u8], profile: CommonProfile) -> Result<Self, R> {
        wire::preflight(raw)?;
        let field = wire::exact(raw)?;
        if !matches!(kind, BlockKind::Choice(_)) {
            wire::root_sequence(field)?;
        }
        let data = parse_inner(kind, field, profile, &mut Budget::new())?;
        Ok(Self {
            raw,
            kind,
            profile,
            data,
        })
    }
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }
    pub fn kind(&self) -> BlockKind {
        self.kind
    }
    pub fn profile(&self) -> CommonProfile {
        self.profile
    }
    pub fn data(&self) -> &CommonData<'a> {
        &self.data
    }
}
pub(in crate::models) fn parse_inner<'a>(
    kind: BlockKind,
    field: Field<'a>,
    profile: CommonProfile,
    budget: &mut Budget,
) -> Result<CommonData<'a>, R> {
    Ok(match kind {
        BlockKind::Version => CommonData::Version(VersionView::parse(field, budget)?),
        BlockKind::Registry => CommonData::Registry(RegistryId::parse(field, budget)?),
        BlockKind::DateTime => CommonData::DateTime(DateTimeView::parse(field, budget)?),
        BlockKind::Quality => CommonData::Quality(ScoredView::parse(field, profile, budget)?),
        BlockKind::PadScore => CommonData::PadScore(ScoredView::parse(field, profile, budget)?),
        BlockKind::ExtendedData => {
            CommonData::ExtendedData(ExtendedDataView::parse(field, budget)?)
        }
        BlockKind::PadData => CommonData::PadData(PadMetadataView::parse(field, profile, budget)?),
        BlockKind::Choice(domain) => {
            CommonData::Choice(ChoiceView::parse(field, domain, profile, budget)?)
        }
        _ => {
            let element = match kind {
                BlockKind::RegistryList => BlockKind::Registry,
                BlockKind::QualityList => BlockKind::Quality,
                BlockKind::PadScoreList => BlockKind::PadScore,
                BlockKind::ExtendedDataList => BlockKind::ExtendedData,
                BlockKind::PadDataList => BlockKind::PadData,
                _ => return Err(R::Tag),
            };
            let mut values = Vec::new();
            for child in wire::children(field)? {
                budget.item()?;
                wire::root_sequence(child)?;
                values.try_reserve(1).map_err(|_| R::Allocation)?;
                values.push(parse_inner(element, child, profile, budget)?);
            }
            CommonData::List(values)
        }
    })
}
/// A protected complete common block, without implicit cloning or serialization.
///
/// ```compile_fail
/// use rmrtd_core::models::iso39794_common::CommonBlock;
/// fn duplicate(block:CommonBlock){let _=block.clone();}
/// ```
///
/// ```compile_fail
/// use rmrtd_core::models::iso39794_common::CommonBlock;
/// fn outlive(block:CommonBlock){let view=block.view();drop(block);drop(view);}
/// ```
pub struct CommonBlock {
    raw: SensitiveBytes,
    kind: BlockKind,
    profile: CommonProfile,
}
impl CommonBlock {
    pub fn parse(kind: BlockKind, raw: &[u8], profile: CommonProfile) -> Result<Self, R> {
        CommonBlockView::parse(kind, raw, profile)?;
        Ok(Self {
            raw: wire::copy(raw)?,
            kind,
            profile,
        })
    }
    /// Assemble complete DER schema fields into a SEQUENCE, with one protected
    /// allocation. Every field and the complete selected schema are validated.
    pub fn new(kind: BlockKind, fields: &[&[u8]], profile: CommonProfile) -> Result<Self, R> {
        if matches!(kind, BlockKind::Choice(_)) {
            return Err(R::Choice);
        }
        let raw = wire::sequence(fields)?;
        for field in fields {
            wire::exact(field)?;
        }
        CommonBlockView::parse(kind, &raw, profile)?;
        Ok(Self { raw, kind, profile })
    }
    pub fn new_choice(
        domain: ChoiceDomain,
        code: u32,
        encoding: ChoiceEncoding,
        extensions: &[&[u8]],
        profile: CommonProfile,
    ) -> Result<Self, R> {
        let raw = wire::declared_choice(code, encoding == ChoiceEncoding::Extension, extensions)?;
        let kind = BlockKind::Choice(domain);
        CommonBlockView::parse(kind, &raw, profile)?;
        Ok(Self { raw, kind, profile })
    }
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }
    pub fn view(&self) -> Result<CommonBlockView<'_>, R> {
        CommonBlockView::parse(self.kind, &self.raw, self.profile)
    }
}
impl zeroize::ZeroizeOnDrop for CommonBlock {}
impl LdsEncode for CommonBlock {
    type Error = R;
    fn encode_lds(&self) -> Result<SensitiveBytes, R> {
        wire::copy(&self.raw)
    }
}
impl LdsEncode for CommonBlockView<'_> {
    type Error = R;
    fn encode_lds(&self) -> Result<SensitiveBytes, R> {
        wire::copy(self.raw)
    }
}
impl std::fmt::Debug for CommonBlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CommonBlock([REDACTED])")
    }
}
impl std::fmt::Debug for CommonBlockView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CommonBlockView([REDACTED])")
    }
}
impl std::fmt::Debug for CommonData<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CommonData([REDACTED])")
    }
}
