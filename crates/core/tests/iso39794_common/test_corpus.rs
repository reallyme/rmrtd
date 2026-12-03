// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::dg::encoding::LdsEncode;
use rmrtd_core::errors::CommonBiometricErrorReason as R;
use rmrtd_core::models::iso39794_common::{
    BlockKind, ChoiceDomain, CommonBlock, CommonBlockView, CommonProfile,
};
use serde::Deserialize;
#[derive(Debug, thiserror::Error)]
pub enum TestError {
    #[error("invalid independent fixture")]
    Fixture,
    #[error(transparent)]
    Common(#[from] R),
}
pub type TestResult = Result<(), TestError>;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Corpus {
    schema_version: u8,
    data_class: String,
    pub cases: Vec<Case>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub id: String,
    pub kind: String,
    pub profile: String,
    pub input_hex: String,
    pub reason: String,
}
pub fn load() -> Result<Corpus, TestError> {
    let c: Corpus = serde_json::from_str(include_str!(
        "../../../../vectors/iso39794_common/cases.json"
    ))
    .map_err(|_| TestError::Fixture)?;
    assert_eq!(c.schema_version, 1);
    assert_eq!(c.data_class, "public_synthetic_iso39794_common");
    Ok(c)
}
pub fn bytes(raw: &str) -> Result<Vec<u8>, TestError> {
    hex::decode(raw).map_err(|_| TestError::Fixture)
}
pub fn kind(value: &str) -> Result<BlockKind, TestError> {
    Ok(match value {
        "version" => BlockKind::Version,
        "registry" => BlockKind::Registry,
        "date" => BlockKind::DateTime,
        "quality" => BlockKind::Quality,
        "pad_score" => BlockKind::PadScore,
        "extended" => BlockKind::ExtendedData,
        "pad" => BlockKind::PadData,
        "registry_list" => BlockKind::RegistryList,
        "quality_list" => BlockKind::QualityList,
        "pad_score_list" => BlockKind::PadScoreList,
        "extended_list" => BlockKind::ExtendedDataList,
        "pad_list" => BlockKind::PadDataList,
        "choice_error" => BlockKind::Choice(ChoiceDomain::ScoringError),
        "choice_decision" => BlockKind::Choice(ChoiceDomain::PadDecision),
        "choice_context" => BlockKind::Choice(ChoiceDomain::CaptureContext),
        "choice_supervision" => BlockKind::Choice(ChoiceDomain::Supervision),
        "choice_criteria" => BlockKind::Choice(ChoiceDomain::Criteria),
        _ => return Err(TestError::Fixture),
    })
}
pub fn profile(value: &str) -> Result<CommonProfile, TestError> {
    match value {
        "iso" => Ok(CommonProfile::Iso),
        "emrtd" => Ok(CommonProfile::Emrtd),
        _ => Err(TestError::Fixture),
    }
}
pub fn reason(value: &str) -> Result<Option<R>, TestError> {
    Ok(match value {
        "accept" => None,
        "der" => Some(R::Der),
        "tag" => Some(R::Tag),
        "missing_field" => Some(R::MissingField),
        "duplicate_field" => Some(R::DuplicateField),
        "field_order" => Some(R::FieldOrder),
        "unknown_field" => Some(R::UnknownField),
        "integer" => Some(R::Integer),
        "range" => Some(R::Range),
        "unsupported_version" => Some(R::UnsupportedVersion),
        "calendar" => Some(R::Calendar),
        "choice" => Some(R::Choice),
        "enum_code" => Some(R::EnumCode),
        "profile" => Some(R::Profile),
        "too_large" => Some(R::TooLarge),
        "list_limit" => Some(R::ListLimit),
        "octet_limit" => Some(R::OctetLimit),
        "allocation" => Some(R::Allocation),
        "arithmetic" => Some(R::Arithmetic),
        _ => return Err(TestError::Fixture),
    })
}
pub fn case(id: &str) -> Result<Case, TestError> {
    load()?
        .cases
        .into_iter()
        .find(|r| r.id == id)
        .ok_or(TestError::Fixture)
}
#[test]
fn independent_corpus_has_precise_typed_outcomes() -> TestResult {
    let c = load()?;
    assert_eq!(c.cases.len(), 5872);
    for row in c.cases {
        let raw = bytes(&row.input_hex)?;
        let outcome = CommonBlockView::parse(kind(&row.kind)?, &raw, profile(&row.profile)?);
        assert_eq!(outcome.err(), reason(&row.reason)?, "{}", row.id);
    }
    Ok(())
}
#[test]
fn every_positive_block_preserves_exact_independent_wire_bytes() -> TestResult {
    for row in load()?.cases.into_iter().filter(|r| r.reason == "accept") {
        let raw = bytes(&row.input_hex)?;
        let owned = CommonBlock::parse(kind(&row.kind)?, &raw, profile(&row.profile)?)?;
        assert_eq!(owned.encode_lds()?.as_slice(), raw);
        assert_eq!(owned.view()?.encode_lds()?.as_slice(), raw);
    }
    Ok(())
}
#[test]
fn checked_construction_uses_independently_encoded_fields() -> TestResult {
    use der_core::{Decode, EncodingRules, Header, Reader, SliceReader, Tag};
    for row in load()?
        .cases
        .into_iter()
        .filter(|r| r.reason == "accept" && !r.kind.starts_with("choice_"))
    {
        let raw = bytes(&row.input_hex)?;
        let mut reader = SliceReader::new_with_encoding_rules(&raw, EncodingRules::Der)
            .map_err(|_| TestError::Fixture)?;
        let header = Header::decode(&mut reader).map_err(|_| TestError::Fixture)?;
        assert_eq!(header.tag(), Tag::Sequence);
        let data = reader
            .read_slice(header.length())
            .map_err(|_| TestError::Fixture)?;
        let mut nested = SliceReader::new_with_encoding_rules(data, EncodingRules::Der)
            .map_err(|_| TestError::Fixture)?;
        let mut fields = Vec::new();
        while !nested.is_finished() {
            let start = usize::try_from(nested.position()).map_err(|_| TestError::Fixture)?;
            let h = Header::decode(&mut nested).map_err(|_| TestError::Fixture)?;
            nested
                .read_slice(h.length())
                .map_err(|_| TestError::Fixture)?;
            let end = usize::try_from(nested.position()).map_err(|_| TestError::Fixture)?;
            fields.push(data.get(start..end).ok_or(TestError::Fixture)?);
        }
        assert_eq!(
            CommonBlock::new(kind(&row.kind)?, &fields, profile(&row.profile)?)?.raw(),
            raw,
            "{}",
            row.id
        );
    }
    Ok(())
}

#[test]
fn typed_choice_construction_matches_independent_choice_encodings() -> TestResult {
    use rmrtd_core::models::iso39794_common::{ChoiceEncoding, ChoiceSelection, CommonData};
    for row in load()?
        .cases
        .into_iter()
        .filter(|r| r.reason == "accept" && r.kind.starts_with("choice_"))
    {
        let raw = bytes(&row.input_hex)?;
        let kind = kind(&row.kind)?;
        let profile = profile(&row.profile)?;
        let view = CommonBlockView::parse(kind, &raw, profile)?;
        let (BlockKind::Choice(domain), CommonData::Choice(value)) = (kind, view.data()) else {
            return Err(TestError::Fixture);
        };
        if let Some(code) = value.numeric_code() {
            let encoding = if value.selection() == ChoiceSelection::Extension {
                ChoiceEncoding::Extension
            } else {
                ChoiceEncoding::Direct
            };
            let extra: Vec<&[u8]> = value.extensions().iter().map(|v| v.encoded()).collect();
            assert_eq!(
                CommonBlock::new_choice(domain, code, encoding, &extra, profile)?.raw(),
                raw
            );
        }
    }
    Ok(())
}
