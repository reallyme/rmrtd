// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::dg::encoding::LdsEncode;
use rmrtd_core::errors::{DataGroupValidationError, IrisErrorReason as R};
use rmrtd_core::models::iris_record::{
    IrisCoordinates, IrisImageInput, IrisQuality, IrisRecord, IrisRecordView, IrisRotation,
    IrisSubtypeInput,
};
use serde::Deserialize;
#[derive(Debug, thiserror::Error)]
pub enum TestError {
    #[error("invalid synthetic fixture")]
    Fixture,
    #[error(transparent)]
    Iris(#[from] R),
    #[error(transparent)]
    Group(#[from] DataGroupValidationError),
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
    pub operation: String,
    pub coordinates: String,
    pub input_hex: String,
    pub reason: String,
}
pub fn load() -> Result<Corpus, TestError> {
    let c: Corpus =
        serde_json::from_str(include_str!("../../../../vectors/iris_record/cases.json"))
            .map_err(|_| TestError::Fixture)?;
    assert_eq!(c.schema_version, 1);
    assert_eq!(c.data_class, "public_synthetic_iris_records");
    Ok(c)
}
pub fn bytes(value: &str) -> Result<Vec<u8>, TestError> {
    hex::decode(value).map_err(|_| TestError::Fixture)
}
pub fn coordinates(value: &str) -> Result<IrisCoordinates, TestError> {
    match value {
        "rectilinear" => Ok(IrisCoordinates::Rectilinear),
        "polar" => Ok(IrisCoordinates::Polar),
        _ => Err(TestError::Fixture),
    }
}
pub fn reason(value: &str) -> Result<Option<R>, TestError> {
    Ok(match value {
        "accept" => None,
        "truncated" => Some(R::Truncated),
        "identifier" => Some(R::Identifier),
        "version" => Some(R::Version),
        "record_length" => Some(R::RecordLength),
        "header_length" => Some(R::HeaderLength),
        "properties" => Some(R::Properties),
        "reserved" => Some(R::Reserved),
        "format" => Some(R::Format),
        "depth" => Some(R::Depth),
        "dimensions" => Some(R::Dimensions),
        "dimension_limit" => Some(R::DimensionLimit),
        "device_identifier" => Some(R::DeviceIdentifier),
        "eye_count" => Some(R::EyeCount),
        "eye" => Some(R::Eye),
        "image_count" => Some(R::ImageCount),
        "image_limit" => Some(R::ImageLimit),
        "sequence" => Some(R::Sequence),
        "quality" => Some(R::Quality),
        "rotation" => Some(R::Rotation),
        "image_length" => Some(R::ImageLength),
        "image_encoding" => Some(R::ImageEncoding),
        _ => return Err(TestError::Fixture),
    })
}
#[test]
fn independent_field_domains_and_malformed_lengths_are_exactly_classified() -> TestResult {
    let c = load()?;
    assert!(c.cases.len() > 2400);
    for row in c.cases {
        assert_eq!(row.operation, "record");
        let raw = bytes(&row.input_hex)?;
        let outcome = IrisRecordView::parse(&raw, coordinates(&row.coordinates)?);
        assert_eq!(outcome.err(), reason(&row.reason)?, "{}", row.id);
    }
    Ok(())
}
#[test]
fn every_valid_record_is_independently_constructed_and_exactly_encoded() -> TestResult {
    for row in load()?.cases.into_iter().filter(|c| c.reason == "accept") {
        let raw = bytes(&row.input_hex)?;
        let coordinates = coordinates(&row.coordinates)?;
        let owned = IrisRecord::parse(&raw, coordinates)?;
        let view = owned.view()?;
        let images: Vec<Vec<IrisImageInput<'_>>> = view
            .eyes()
            .iter()
            .map(|eye| {
                eye.images()
                    .iter()
                    .map(|v| IrisImageInput {
                        header: v.header(),
                        payload: v.image_bytes(),
                    })
                    .collect()
            })
            .collect();
        let eyes: Vec<IrisSubtypeInput<'_>> = view
            .eyes()
            .iter()
            .zip(&images)
            .map(|(eye, images)| {
                Ok(IrisSubtypeInput {
                    eye: eye.eye()?,
                    images,
                })
            })
            .collect::<Result<_, R>>()?;
        assert_eq!(
            IrisRecord::new(view.header().raw(), &eyes, coordinates)?.raw(),
            raw,
            "{}",
            row.id
        );
        assert_eq!(owned.encode_lds()?.as_slice(), raw);
        assert_eq!(view.encode_lds()?.as_slice(), raw);
        for eye in view.eyes() {
            assert_eq!(eye.encode_lds()?.as_slice(), eye.raw());
            for image in eye.images() {
                assert_eq!(image.encode_lds()?.as_slice(), image.raw());
            }
        }
    }
    Ok(())
}
#[test]
fn signed_angles_quality_statuses_and_unspecified_dimensions_are_distinct() -> TestResult {
    for (id, rotation) in [
        ("rotation_32768", IrisRotation::Encoded(i16::MIN)),
        ("rotation_65534", IrisRotation::Encoded(-2)),
        ("rotation_65535", IrisRotation::Unspecified),
    ] {
        let row = load()?
            .cases
            .into_iter()
            .find(|v| v.id == id)
            .ok_or(TestError::Fixture)?;
        let raw = bytes(&row.input_hex)?;
        let view = IrisRecordView::parse(&raw, IrisCoordinates::Rectilinear)?;
        assert_eq!(view.eyes()[0].images()[0].rotation(), rotation);
        assert_eq!(view.header().width(), None);
    }
    for (value, expected) in [
        (0, IrisQuality::Score(0)),
        (253, IrisQuality::Unavailable),
        (254, IrisQuality::NotSupported),
        (255, IrisQuality::NotRecorded),
    ] {
        assert_eq!(IrisQuality::try_from(value)?, expected);
    }
    Ok(())
}
#[test]
fn every_prefix_has_a_bounded_typed_failure() -> TestResult {
    let raw = include_bytes!("../../../../vectors/iris_record/single_iir.bin");
    for length in 0..raw.len() {
        assert!(IrisRecordView::parse(&raw[..length], IrisCoordinates::Rectilinear).is_err());
    }
    Ok(())
}

#[test]
fn all_accepted_property_fields_have_the_standard_bit_meaning() -> TestResult {
    use rmrtd_core::models::iris_record::IrisScan;
    for row in load()?
        .cases
        .into_iter()
        .filter(|v| v.id.starts_with("properties_") && v.reason == "accept")
    {
        let raw = bytes(&row.input_hex)?;
        let view = IrisRecordView::parse(&raw, coordinates(&row.coordinates)?)?;
        let h = view.header();
        let bits = u16::from_be_bytes([raw[17], raw[18]]);
        assert_eq!(h.occlusions_marked(), bits & 0x40 != 0);
        assert_eq!(h.maximum_occlusion_fill(), bits & 0x80 != 0);
        assert_eq!(h.boundaries_extracted(), bits & 0x100 != 0);
        assert_eq!(
            h.scan(),
            match (bits >> 4) & 3 {
                0 => IrisScan::Corrected,
                1 => IrisScan::Progressive,
                2 => IrisScan::InterlacedFrame,
                _ => IrisScan::InterlacedField,
            }
        );
    }
    Ok(())
}
