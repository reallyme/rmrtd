// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    ChoiceDomain, ChoiceView, CommonProfile, DateTimeView, ExtendedDataView, ScoredView,
    wire::{self, Budget, Field, Fields, UnknownField},
};
use crate::errors::CommonBiometricErrorReason as R;
use zeroize::Zeroize;
#[derive(Clone, Copy, PartialEq, Eq)]
enum ChoiceRole {
    Decision,
    CaptureContext,
    Supervision,
    Criteria,
}
/// Received PAD claims. No decision, challenge or score authenticates a chip,
/// binds a verifier challenge, proves freshness, or establishes holder presence.
pub struct PadMetadataView<'a> {
    choices: Vec<(ChoiceRole, ChoiceView<'a>)>,
    scores: Option<Vec<ScoredView<'a>>>,
    extended: Option<Vec<ExtendedDataView<'a>>>,
    risk: Option<u8>,
    parameter: Option<&'a [u8]>,
    challenges: Option<Vec<&'a [u8]>>,
    date: Option<DateTimeView<'a>>,
    extensions: Vec<UnknownField<'a>>,
}
impl<'a> PadMetadataView<'a> {
    pub(super) fn parse(
        field: Field<'a>,
        profile: CommonProfile,
        budget: &mut Budget,
    ) -> Result<Self, R> {
        let f = Fields::parse(
            field,
            &[true, true, true, true, true, false, true, false, true, true],
            true,
            budget,
        )?;
        let mut choices = Vec::new();
        for (number, role, domain) in [
            (0, ChoiceRole::Decision, ChoiceDomain::PadDecision),
            (3, ChoiceRole::CaptureContext, ChoiceDomain::CaptureContext),
            (4, ChoiceRole::Supervision, ChoiceDomain::Supervision),
            (6, ChoiceRole::Criteria, ChoiceDomain::Criteria),
        ] {
            if let Some(value) = choice(f.get(number), domain, profile, budget)? {
                choices.try_reserve(1).map_err(|_| R::Allocation)?;
                choices.push((role, value));
            }
        }
        let scores = if let Some(v) = f.get(1) {
            let mut scores = Vec::new();
            for v in wire::children(v)? {
                budget.item()?;
                wire::root_sequence(v)?;
                scores.try_reserve(1).map_err(|_| R::Allocation)?;
                scores.push(ScoredView::parse(v, profile, budget)?);
            }
            Some(scores)
        } else {
            None
        };
        let extended = if let Some(v) = f.get(2) {
            let mut values = Vec::new();
            for v in wire::children(v)? {
                budget.item()?;
                wire::root_sequence(v)?;
                values.try_reserve(1).map_err(|_| R::Allocation)?;
                values.push(ExtendedDataView::parse(v, budget)?);
            }
            Some(values)
        } else {
            None
        };
        let risk = zeroize::Zeroizing::new(
            f.get(5)
                .map(|v| wire::range(v, 0, 100).and_then(|v| u8::try_from(v).map_err(|_| R::Range)))
                .transpose()?,
        );
        let parameter = if let Some(v) = f.get(7) {
            budget.octets(v.body)?;
            Some(v.body)
        } else {
            None
        };
        let challenges = if let Some(v) = f.get(8) {
            let mut values = Vec::new();
            for v in wire::children(v)? {
                budget.item()?;
                if v.tag != der_core::Tag::OctetString {
                    return Err(R::Tag);
                }
                budget.octets(v.body)?;
                values.try_reserve(1).map_err(|_| R::Allocation)?;
                values.push(v.body);
            }
            Some(values)
        } else {
            None
        };
        let date = f
            .get(9)
            .map(|v| DateTimeView::parse(v, budget))
            .transpose()?;
        Ok(Self {
            choices,
            scores,
            extended,
            risk: *risk,
            parameter,
            challenges,
            date,
            extensions: f.unknown,
        })
    }
    fn choice(&self, role: ChoiceRole) -> Option<&ChoiceView<'a>> {
        self.choices.iter().find(|v| v.0 == role).map(|v| &v.1)
    }
    pub fn decision(&self) -> Option<&ChoiceView<'a>> {
        self.choice(ChoiceRole::Decision)
    }
    pub fn scores(&self) -> Option<&[ScoredView<'a>]> {
        self.scores.as_deref()
    }
    pub fn extended_data(&self) -> Option<&[ExtendedDataView<'a>]> {
        self.extended.as_deref()
    }
    pub fn capture_context(&self) -> Option<&ChoiceView<'a>> {
        self.choice(ChoiceRole::CaptureContext)
    }
    pub fn supervision(&self) -> Option<&ChoiceView<'a>> {
        self.choice(ChoiceRole::Supervision)
    }
    pub fn risk_level(&self) -> Option<u8> {
        self.risk
    }
    pub fn criteria(&self) -> Option<&ChoiceView<'a>> {
        self.choice(ChoiceRole::Criteria)
    }
    pub fn parameter(&self) -> Option<&'a [u8]> {
        self.parameter
    }
    pub fn challenges(&self) -> Option<&[&'a [u8]]> {
        self.challenges.as_deref()
    }
    pub fn capture_date_time(&self) -> Option<&DateTimeView<'a>> {
        self.date.as_ref()
    }
    pub fn extensions(&self) -> &[UnknownField<'a>] {
        &self.extensions
    }
}
fn choice<'a>(
    value: Option<Field<'a>>,
    domain: ChoiceDomain,
    profile: CommonProfile,
    budget: &mut Budget,
) -> Result<Option<ChoiceView<'a>>, R> {
    value
        .map(|v| wire::exact(v.body).and_then(|v| ChoiceView::parse(v, domain, profile, budget)))
        .transpose()
}
impl Drop for PadMetadataView<'_> {
    fn drop(&mut self) {
        self.risk.zeroize();
    }
}
impl zeroize::ZeroizeOnDrop for PadMetadataView<'_> {}
impl std::fmt::Debug for PadMetadataView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PadMetadataView([REDACTED])")
    }
}
