// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::dg::encoding::LdsEncode;
use rmrtd_core::errors::{CommonBiometricErrorReason as C, ModernFaceErrorReason as R};
use rmrtd_core::models::iso39794_face::{
    FaceBlock, FaceBlockKind as K, FaceBlockView, FaceEnumDomain as D, FaceProfile,
};
use serde::Deserialize;
#[derive(Debug, thiserror::Error)]
pub enum TestError {
    #[error(transparent)]
    DataGroup(#[from] rmrtd_core::DataGroupValidationError),
    #[error("invalid independent face fixture")]
    Fixture,
    #[error(transparent)]
    Face(#[from] R),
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
    let c: Corpus =
        serde_json::from_str(include_str!("../../../../vectors/iso39794_face/cases.json"))
            .map_err(|_| TestError::Fixture)?;
    assert_eq!(c.schema_version, 1);
    assert_eq!(c.data_class, "public_synthetic_iso39794_face");
    Ok(c)
}
pub fn bytes(s: &str) -> Result<Vec<u8>, TestError> {
    hex::decode(s).map_err(|_| TestError::Fixture)
}
pub fn kind(s: &str) -> Result<K, TestError> {
    Ok(match s {
        "data" => K::Data,
        "representation" => K::Representation,
        "image_2d" => K::Image2D,
        "information" => K::Information2D,
        "capture_2d" => K::Capture2D,
        "capture" => K::CaptureDevice,
        "spectral" => K::Spectral,
        "identity" => K::Identity,
        "expression" => K::Expression,
        "properties" => K::Properties,
        "processing" => K::Processing,
        "pose" => K::Pose,
        "angle" => K::Angle,
        "size" => K::ImageSize,
        "measurements" => K::Measurements,
        "colour" => K::ColourMapping,
        "colour_entry" => K::ColourEntry,
        "coordinate_2d" => K::Coordinates2D,
        "coordinate_3d" => K::Coordinates3D,
        "texture" => K::Texture,
        "landmark" => K::Landmark,
        "landmark_kind" => K::LandmarkKind,
        "landmark_coordinates" => K::LandmarkCoordinates,
        "anthropometric" => K::AnthropometricLandmark,
        "image_representation" => K::ImageRepresentation,
        "representation_list" => K::RepresentationList,
        "landmark_list" => K::LandmarkList,
        "coordinate_list" => K::Coordinate2DList,
        "colour_list" => K::ColourEntryList,
        "enum_gender" => K::Enumeration(D::Gender),
        "enum_eye" => K::Enumeration(D::EyeColour),
        "enum_hair" => K::Enumeration(D::HairColour),
        "enum_technology" => K::Enumeration(D::CaptureTechnology),
        "enum_format" => K::Enumeration(D::ImageFormat),
        "enum_kind" => K::Enumeration(D::ImageKind),
        "enum_lossy" => K::Enumeration(D::LossyAttempts),
        "enum_space" => K::Enumeration(D::ColourSpace),
        "enum_mpeg" => K::Enumeration(D::Mpeg),
        "enum_name" => K::Enumeration(D::AnthropometricName),
        "enum_point_name" => K::Enumeration(D::AnthropometricPointName),
        "enum_point_id" => K::Enumeration(D::AnthropometricPointId),
        _ => return Err(TestError::Fixture),
    })
}
pub fn profile(s: &str) -> Result<FaceProfile, TestError> {
    match s {
        "iso" => Ok(FaceProfile::Iso),
        "emrtd" => Ok(FaceProfile::EmrtdPrimary),
        "additional" => Ok(FaceProfile::EmrtdAdditional),
        _ => Err(TestError::Fixture),
    }
}
pub fn reason(s: &str) -> Result<Option<R>, TestError> {
    Ok(match s {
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
        "coordinate_bounds" => Some(R::CoordinateBounds),
        "image_encoding" => Some(R::ImageEncoding),
        "image_limit" => Some(R::ImageLimit),
        "integer_limit" => Some(R::IntegerLimit),
        "node_limit" => Some(R::NodeLimit),
        "range" => Some(R::Range),
        "boolean" => Some(R::Boolean),
        "enum_code" => Some(R::EnumCode),
        "profile" => Some(R::Profile),
        "unsupported_representation" => Some(R::UnsupportedRepresentation),
        "representation_count" => Some(R::RepresentationCount),
        "dimension_limit" => Some(R::DimensionLimit),
        "duplicate_representation" => Some(R::DuplicateRepresentation),
        _ => return Err(TestError::Fixture),
    })
}
pub fn case(id: &str) -> Result<Case, TestError> {
    load()?
        .cases
        .into_iter()
        .find(|v| v.id == id)
        .ok_or(TestError::Fixture)
}
#[test]
fn all_independent_schema_cases_have_precise_outcomes() -> TestResult {
    let corpus = load()?;
    assert_eq!(corpus.cases.len(), 12301);
    let mut ids = std::collections::BTreeSet::new();
    for row in corpus.cases {
        assert!(ids.insert(row.id.clone()), "{}", row.id);
        let raw = bytes(&row.input_hex)?;
        assert_eq!(
            FaceBlockView::parse(kind(&row.kind)?, &raw, profile(&row.profile)?).err(),
            reason(&row.reason)?,
            "{}",
            row.id
        );
    }
    Ok(())
}
#[test]
fn all_positive_blocks_encode_exact_independent_evidence() -> TestResult {
    for row in load()?.cases.into_iter().filter(|r| r.reason == "accept") {
        let raw = bytes(&row.input_hex)?;
        let owned = FaceBlock::parse(kind(&row.kind)?, &raw, profile(&row.profile)?)?;
        assert_eq!(owned.encode_lds()?.as_slice(), raw, "{}", row.id);
        assert_eq!(owned.view()?.encode_lds()?.as_slice(), raw, "{}", row.id);
    }
    Ok(())
}
pub fn fields(raw: &[u8]) -> Result<Vec<&[u8]>, TestError> {
    use der_core::{Decode, EncodingRules, Header, Reader, SliceReader};
    let mut r = SliceReader::new_with_encoding_rules(raw, EncodingRules::Der)
        .map_err(|_| TestError::Fixture)?;
    let h = Header::decode(&mut r).map_err(|_| TestError::Fixture)?;
    let content = r.read_slice(h.length()).map_err(|_| TestError::Fixture)?;
    let mut r = SliceReader::new_with_encoding_rules(content, EncodingRules::Der)
        .map_err(|_| TestError::Fixture)?;
    let mut fields = Vec::new();
    while !r.is_finished() {
        let start = usize::try_from(r.position()).map_err(|_| TestError::Fixture)?;
        let h = Header::decode(&mut r).map_err(|_| TestError::Fixture)?;
        r.read_slice(h.length()).map_err(|_| TestError::Fixture)?;
        let end = usize::try_from(r.position()).map_err(|_| TestError::Fixture)?;
        fields.push(content.get(start..end).ok_or(TestError::Fixture)?);
    }
    Ok(fields)
}
#[test]
fn independent_fields_construct_every_sequence_and_application_block() -> TestResult {
    for row in load()?.cases.into_iter().filter(|r| {
        r.reason == "accept"
            && !r.kind.starts_with("enum_")
            && !matches!(
                r.kind.as_str(),
                "landmark_kind"
                    | "landmark_coordinates"
                    | "anthropometric"
                    | "image_representation"
            )
    }) {
        let raw = bytes(&row.input_hex)?;
        let result = FaceBlock::new(kind(&row.kind)?, &fields(&raw)?, profile(&row.profile)?)?;
        assert_eq!(result.raw(), raw, "{}", row.id);
    }
    Ok(())
}
