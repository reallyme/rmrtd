// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    ChoiceDomain, ChoiceView, CommonProfile,
    wire::{self, Budget, Field, Fields, UnknownField},
};
use crate::errors::CommonBiometricErrorReason as R;
use std::num::NonZeroU16;
use zeroize::Zeroize;
// Registry IDs identify public algorithms/organizations, not a holder or capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegistryId {
    organization: NonZeroU16,
    id: NonZeroU16,
}
impl RegistryId {
    pub fn new(organization: u16, id: u16) -> Result<Self, R> {
        Ok(Self {
            organization: NonZeroU16::new(organization).ok_or(R::Range)?,
            id: NonZeroU16::new(id).ok_or(R::Range)?,
        })
    }
    pub fn organization(self) -> u16 {
        self.organization.get()
    }
    pub fn id(self) -> u16 {
        self.id.get()
    }
    pub(super) fn parse(field: Field<'_>, budget: &mut Budget) -> Result<Self, R> {
        let fields = Fields::parse(field, &[false, false], false, budget)?;
        Self::new(
            u16::try_from(wire::range(fields.required(0)?, 1, 65535)?).map_err(|_| R::Range)?,
            u16::try_from(wire::range(fields.required(1)?, 1, 65535)?).map_err(|_| R::Range)?,
        )
    }
}
pub struct VersionView<'a> {
    generation: u16,
    year: u16,
    extensions: Vec<UnknownField<'a>>,
}
impl<'a> VersionView<'a> {
    pub(super) fn parse(field: Field<'a>, budget: &mut Budget) -> Result<Self, R> {
        let fields = Fields::parse(field, &[false, false], true, budget)?;
        let generation =
            u16::try_from(wire::range(fields.required(0)?, 3, 65535)?).map_err(|_| R::Range)?;
        let year =
            u16::try_from(wire::range(fields.required(1)?, 2019, 9999)?).map_err(|_| R::Range)?;
        // Generation changes are incompatible; a newer year within generation 3
        // can add unknown elements under ISO/IEC 39794-1 9.6 extensibility rules.
        if generation != 3 {
            return Err(R::UnsupportedVersion);
        }
        Ok(Self {
            generation,
            year,
            extensions: fields.unknown,
        })
    }
    pub fn generation(&self) -> u16 {
        self.generation
    }
    pub fn year(&self) -> u16 {
        self.year
    }
    pub fn extensions(&self) -> &[UnknownField<'a>] {
        &self.extensions
    }
}
/// A received quality, PAD or confidence result from the ISO/IEC 39794 common
/// ASN.1 module. A reported failure remains distinct from a measured zero;
/// optional absence is represented by the containing schema, not this union.
pub enum ScoreOrError<'a> {
    Score(u8),
    Error(ChoiceView<'a>),
}
impl<'a> ScoreOrError<'a> {
    pub(in crate::models) fn parse(
        outer: Field<'a>,
        profile: CommonProfile,
        budget: &mut Budget,
    ) -> Result<Self, R> {
        // X.680 (2021) 31.2.7(c): tagging a CHOICE is EXPLICIT even in an IMPLICIT TAGS module.
        let choice = wire::exact(outer.form(true)?.body)?;
        match choice.context()? {
            0 => Ok(Self::Score(
                u8::try_from(wire::range(choice, 0, 100)?).map_err(|_| R::Range)?,
            )),
            1 => {
                let error = wire::exact(choice.form(true)?.body)?;
                Ok(Self::Error(ChoiceView::parse(
                    error,
                    ChoiceDomain::ScoringError,
                    profile,
                    budget,
                )?))
            }
            _ => Err(R::Choice),
        }
    }
}
impl Drop for ScoreOrError<'_> {
    fn drop(&mut self) {
        if let Self::Score(score) = self {
            score.zeroize();
        }
    }
}
impl zeroize::ZeroizeOnDrop for ScoreOrError<'_> {}
pub struct ScoredView<'a> {
    algorithm: RegistryId,
    value: ScoreOrError<'a>,
    extensions: Vec<UnknownField<'a>>,
}
impl<'a> ScoredView<'a> {
    pub(super) fn parse(
        field: Field<'a>,
        profile: CommonProfile,
        budget: &mut Budget,
    ) -> Result<Self, R> {
        let fields = Fields::parse(field, &[true, true], true, budget)?;
        Ok(Self {
            algorithm: RegistryId::parse(fields.required(0)?, budget)?,
            value: ScoreOrError::parse(fields.required(1)?, profile, budget)?,
            extensions: fields.unknown,
        })
    }
    pub fn algorithm(&self) -> RegistryId {
        self.algorithm
    }
    pub fn value(&self) -> &ScoreOrError<'a> {
        &self.value
    }
    pub fn extensions(&self) -> &[UnknownField<'a>] {
        &self.extensions
    }
}
pub struct ExtendedDataView<'a> {
    registry: RegistryId,
    data: &'a [u8],
}
impl<'a> ExtendedDataView<'a> {
    pub(super) fn parse(field: Field<'a>, budget: &mut Budget) -> Result<Self, R> {
        let fields = Fields::parse(field, &[true, false], false, budget)?;
        let registry = RegistryId::parse(fields.required(0)?, budget)?;
        let data = fields.required(1)?.body;
        budget.octets(data)?;
        Ok(Self { registry, data })
    }
    pub fn registry(&self) -> RegistryId {
        self.registry
    }
    pub fn data(&self) -> &'a [u8] {
        self.data
    }
}
impl std::fmt::Debug for VersionView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VersionView([REDACTED])")
    }
}
impl std::fmt::Debug for ScoredView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ScoredView([REDACTED])")
    }
}
impl std::fmt::Debug for ScoreOrError<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ScoreOrError([REDACTED])")
    }
}
impl std::fmt::Debug for ExtendedDataView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ExtendedDataView([REDACTED])")
    }
}
