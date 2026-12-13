// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::dg::encoding::LdsEncode;
use rmrtd_core::errors::{CommonBiometricErrorReason as C, ModernFingerErrorReason as R};
use rmrtd_core::models::iso39794_finger::{
    FingerBlock, FingerBlockKind as K, FingerBlockView, FingerCodeDomain as D,
};
use serde::Deserialize;
#[derive(Debug, thiserror::Error)]
pub enum TestError {
    #[error("invalid independent fingerprint fixture")]
    Fixture,
    #[error(transparent)]
    Modern(#[from] R),
    #[error(transparent)]
    DataGroup(#[from] rmrtd_core::DataGroupValidationError),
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
    pub input_hex: String,
    pub reason: String,
}
pub fn load() -> Result<Corpus, TestError> {
    let value: Corpus = serde_json::from_str(include_str!(
        "../../../../vectors/iso39794_finger/cases.json"
    ))
    .map_err(|_| TestError::Fixture)?;
    assert_eq!(value.schema_version, 1);
    assert_eq!(value.data_class, "public_synthetic_iso39794_finger");
    Ok(value)
}
pub fn bytes(raw: &str) -> Result<Vec<u8>, TestError> {
    hex::decode(raw).map_err(|_| TestError::Fixture)
}
pub fn kind(raw: &str) -> Result<K, TestError> {
    Ok(match raw {
        "data" => K::Data,
        "representation" => K::Representation,
        "capture" => K::CaptureDevice,
        "sampling" => K::Sampling,
        "segmentation" => K::Segmentation,
        "segment" => K::Segment,
        "annotation" => K::Annotation,
        "coordinate" => K::Coordinates2D,
        "representation_list" => K::RepresentationList,
        "segmentation_list" => K::SegmentationList,
        "segment_list" => K::SegmentList,
        "annotation_list" => K::AnnotationList,
        "coordinate_list" => K::CoordinateList,
        "enum_position" => K::Enumeration(D::Position),
        "enum_impression" => K::Enumeration(D::Impression),
        "enum_format" => K::Enumeration(D::ImageFormat),
        "enum_technology" => K::Enumeration(D::Technology),
        "enum_reason" => K::Enumeration(D::AnnotationReason),
        _ => return Err(TestError::Fixture),
    })
}
pub fn reason(raw: &str) -> Result<Option<R>, TestError> {
    Ok(match raw {
        "accept" => None,
        "common_der" => Some(C::Der.into()),
        "common_tag" => Some(C::Tag.into()),
        "common_missing_field" => Some(C::MissingField.into()),
        "common_duplicate_field" => Some(C::DuplicateField.into()),
        "common_field_order" => Some(C::FieldOrder.into()),
        "common_unknown_field" => Some(C::UnknownField.into()),
        "common_integer" => Some(C::Integer.into()),
        "common_choice" => Some(C::Choice.into()),
        "common_list_limit" => Some(C::ListLimit.into()),
        "common_octet_limit" => Some(C::OctetLimit.into()),
        "common_range" => Some(C::Range.into()),
        "common_enum_code" => Some(C::EnumCode.into()),
        "range" => Some(R::Range),
        "enum_code" => Some(R::EnumCode),
        "boolean" => Some(R::Boolean),
        "coordinate_count" => Some(R::CoordinateCount),
        "representation_count" => Some(R::RepresentationCount),
        "image_encoding" => Some(R::ImageEncoding),
        "image_limit" => Some(R::ImageLimit),
        "comment" => Some(R::Comment),
        "node_limit" => Some(R::NodeLimit),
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
pub fn fields(raw: &[u8]) -> Result<Vec<&[u8]>, TestError> {
    use der_core::{Decode, EncodingRules, Header, Reader, SliceReader};
    let mut reader = SliceReader::new_with_encoding_rules(raw, EncodingRules::Der)
        .map_err(|_| TestError::Fixture)?;
    let header = Header::decode(&mut reader).map_err(|_| TestError::Fixture)?;
    let content = reader
        .read_slice(header.length())
        .map_err(|_| TestError::Fixture)?;
    let mut reader = SliceReader::new_with_encoding_rules(content, EncodingRules::Der)
        .map_err(|_| TestError::Fixture)?;
    let mut fields = Vec::new();
    while !reader.is_finished() {
        let start = usize::try_from(reader.position()).map_err(|_| TestError::Fixture)?;
        let h = Header::decode(&mut reader).map_err(|_| TestError::Fixture)?;
        reader
            .read_slice(h.length())
            .map_err(|_| TestError::Fixture)?;
        let end = usize::try_from(reader.position()).map_err(|_| TestError::Fixture)?;
        fields.push(content.get(start..end).ok_or(TestError::Fixture)?);
    }
    Ok(fields)
}
#[test]
fn all_independent_schema_cases_have_precise_typed_outcomes() -> TestResult {
    let corpus = load()?;
    assert_eq!(corpus.cases.len(), 8025);
    let mut ids = std::collections::BTreeSet::new();
    for row in corpus.cases {
        assert!(ids.insert(row.id.clone()), "{}", row.id);
        assert_eq!(
            FingerBlockView::parse(kind(&row.kind)?, &bytes(&row.input_hex)?).err(),
            reason(&row.reason)?,
            "{}",
            row.id
        );
    }
    Ok(())
}
#[test]
fn every_positive_block_preserves_exact_independent_evidence() -> TestResult {
    for row in load()?.cases.into_iter().filter(|r| r.reason == "accept") {
        let raw = bytes(&row.input_hex)?;
        let owner = FingerBlock::parse(kind(&row.kind)?, &raw)?;
        assert_eq!(owner.encode_lds()?.as_slice(), raw, "{}", row.id);
        assert_eq!(owner.view()?.encode_lds()?.as_slice(), raw, "{}", row.id);
    }
    Ok(())
}
#[test]
fn every_positive_sequence_and_application_block_constructs_from_independent_fields() -> TestResult
{
    for row in load()?
        .cases
        .into_iter()
        .filter(|r| r.reason == "accept" && !r.kind.starts_with("enum_"))
    {
        let raw = bytes(&row.input_hex)?;
        assert_eq!(
            FingerBlock::new(kind(&row.kind)?, &fields(&raw)?)?.raw(),
            raw,
            "{}",
            row.id
        );
    }
    Ok(())
}
