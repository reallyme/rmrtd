// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    CommonProfile,
    wire::{self, Budget, Field, Fields, UnknownField},
};
use crate::errors::CommonBiometricErrorReason as R;
// These closed classification codes carry neither biometric payload nor holder IDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportedPadDecision {
    NoAttack,
    Attack,
    FailureToAssess,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportedCaptureContext {
    Enrolment,
    Verification,
    Identification,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportedSupervision {
    Unknown,
    Controlled,
    Assisted,
    Observed,
    Unattended,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportedCriteria {
    Unknown,
    Individual,
    Common,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChoiceDomain {
    ScoringError,
    PadDecision,
    CaptureContext,
    Supervision,
    Criteria,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommonCode {
    FailureToAssess,
    Decision(ReportedPadDecision),
    Capture(ReportedCaptureContext),
    Supervision(ReportedSupervision),
    Criteria(ReportedCriteria),
}
impl ChoiceDomain {
    fn decode(self, code: u32) -> Result<CommonCode, R> {
        Ok(match (self, code) {
            (Self::ScoringError, 0) => CommonCode::FailureToAssess,
            (Self::PadDecision, 0) => CommonCode::Decision(ReportedPadDecision::NoAttack),
            (Self::PadDecision, 1) => CommonCode::Decision(ReportedPadDecision::Attack),
            (Self::PadDecision, 2) => CommonCode::Decision(ReportedPadDecision::FailureToAssess),
            (Self::CaptureContext, 0) => CommonCode::Capture(ReportedCaptureContext::Enrolment),
            (Self::CaptureContext, 1) => CommonCode::Capture(ReportedCaptureContext::Verification),
            (Self::CaptureContext, 2) => {
                CommonCode::Capture(ReportedCaptureContext::Identification)
            }
            (Self::Supervision, 0) => CommonCode::Supervision(ReportedSupervision::Unknown),
            (Self::Supervision, 1) => CommonCode::Supervision(ReportedSupervision::Controlled),
            (Self::Supervision, 2) => CommonCode::Supervision(ReportedSupervision::Assisted),
            (Self::Supervision, 3) => CommonCode::Supervision(ReportedSupervision::Observed),
            (Self::Supervision, 4) => CommonCode::Supervision(ReportedSupervision::Unattended),
            (Self::Criteria, 0) => CommonCode::Criteria(ReportedCriteria::Unknown),
            (Self::Criteria, 1) => CommonCode::Criteria(ReportedCriteria::Individual),
            (Self::Criteria, 2) => CommonCode::Criteria(ReportedCriteria::Common),
            _ => return Err(R::EnumCode),
        })
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChoiceSelection {
    Direct,
    Extension,
}
pub struct ChoiceView<'a> {
    raw: &'a [u8],
    selection: ChoiceSelection,
    code: Option<CommonCode>,
    numeric: Option<u32>,
    extensions: Vec<UnknownField<'a>>,
}
impl<'a> ChoiceView<'a> {
    pub(super) fn parse(
        field: Field<'a>,
        domain: ChoiceDomain,
        profile: CommonProfile,
        budget: &mut Budget,
    ) -> Result<Self, R> {
        let alternative = field.context()?;
        // ICAO TR 39794-5 application profile 4.1 requires extensionBlock [1],
        // even when its fallback is the only value. General ISO also permits code [0].
        if profile == CommonProfile::Emrtd && alternative != 1 {
            return Err(R::Profile);
        }
        let (selection, code, numeric, extensions) = match alternative {
            0 => {
                let n = wire::number(field)?;
                (
                    ChoiceSelection::Direct,
                    Some(domain.decode(n)?),
                    Some(n),
                    Vec::new(),
                )
            }
            1 => {
                let fields = Fields::parse(field, &[false], true, budget)?;
                let n = wire::number(fields.required(0)?)?;
                (
                    ChoiceSelection::Extension,
                    Some(domain.decode(n)?),
                    Some(n),
                    fields.unknown,
                )
            }
            // The common module's CHOICE has no extension marker. Future
            // codes belong inside its extensible SEQUENCE with a known fallback.
            _ => return Err(R::Choice),
        };
        Ok(Self {
            raw: field.raw,
            selection,
            code,
            numeric,
            extensions,
        })
    }
    pub fn encoded(&self) -> &'a [u8] {
        self.raw
    }
    pub fn selection(&self) -> ChoiceSelection {
        self.selection
    }
    pub fn reported_code(&self) -> Option<CommonCode> {
        self.code
    }
    pub fn numeric_code(&self) -> Option<u32> {
        self.numeric
    }
    pub fn extensions(&self) -> &[UnknownField<'a>] {
        &self.extensions
    }
}
impl std::fmt::Debug for ChoiceView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ChoiceView([REDACTED])")
    }
}
