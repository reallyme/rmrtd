// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::dg::encoding::LdsEncode;
use rmrtd_core::errors::FingerErrorReason as R;
use rmrtd_core::models::finger_record::{
    FingerCompression, FingerImage, FingerImageView, FingerRecord, FingerRecordView,
};
use serde::Deserialize;
#[derive(Debug, thiserror::Error)]
pub enum TestError {
    #[error("invalid synthetic fixture")]
    Fixture,
    #[error(transparent)]
    Record(#[from] R),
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
    pub compression: u8,
    pub depth: u8,
    pub input_hex: String,
    pub reason: String,
}
pub fn load() -> Result<Corpus, TestError> {
    let c: Corpus =
        serde_json::from_str(include_str!("../../../../vectors/finger_record/cases.json"))
            .map_err(|_| TestError::Fixture)?;
    assert_eq!(c.schema_version, 1);
    assert_eq!(c.data_class, "public_synthetic_finger_records");
    Ok(c)
}
pub fn bytes(value: &str) -> Result<Vec<u8>, TestError> {
    hex::decode(value).map_err(|_| TestError::Fixture)
}
pub fn reason(value: &str) -> Result<Option<R>, TestError> {
    Ok(match value {
        "accept" => None,
        "truncated" => Some(R::Truncated),
        "identifier" => Some(R::Identifier),
        "version" => Some(R::Version),
        "record_length" => Some(R::RecordLength),
        "image_length" => Some(R::ImageLength),
        "image_count" => Some(R::ImageCount),
        "reserved" => Some(R::Reserved),
        "capture_device" => Some(R::CaptureDevice),
        "acquisition_level" => Some(R::AcquisitionLevel),
        "scale_units" => Some(R::ScaleUnits),
        "resolution" => Some(R::Resolution),
        "depth" => Some(R::Depth),
        "compression" => Some(R::Compression),
        "position" => Some(R::Position),
        "views" => Some(R::Views),
        "quality" => Some(R::Quality),
        "impression" => Some(R::Impression),
        "dimensions" => Some(R::Dimensions),
        "dimension_limit" => Some(R::DimensionLimit),
        "image_encoding" => Some(R::ImageEncoding),
        "pixel_value" => Some(R::PixelValue),
        _ => return Err(TestError::Fixture),
    })
}
#[test]
fn independent_corpus_covers_exact_metadata_ranges_and_boundaries() -> TestResult {
    let c = load()?;
    assert!(c.cases.len() > 2100);
    let mut accepted = 0;
    let mut rejected = 0;
    for row in c.cases {
        let raw = bytes(&row.input_hex)?;
        let outcome = if row.operation == "record" {
            FingerRecordView::parse(&raw).map(|_| ())
        } else {
            FingerImageView::parse(
                &raw,
                FingerCompression::try_from(row.compression)?,
                row.depth,
            )
            .map(|_| ())
        };
        assert_eq!(outcome.err(), reason(&row.reason)?, "{}", row.id);
        if row.reason == "accept" {
            accepted += 1
        } else {
            rejected += 1
        }
    }
    assert!(accepted > 180 && rejected > 1700);
    Ok(())
}
#[test]
fn every_accepted_record_and_image_has_an_independent_checked_encoder() -> TestResult {
    for row in load()?.cases.into_iter().filter(|c| c.reason == "accept") {
        let raw = bytes(&row.input_hex)?;
        if row.operation == "record" {
            let record = FingerRecord::parse(&raw)?;
            let view = record.view()?;
            let mut images = Vec::new();
            for image in view.images() {
                let h = <&[u8; 14]>::try_from(image.raw().get(..14).ok_or(TestError::Fixture)?)
                    .map_err(|_| TestError::Fixture)?;
                images.push(FingerImage::new(
                    h,
                    image.image_bytes(),
                    image.compression(),
                    image.depth(),
                )?);
            }
            assert_eq!(record.encode_lds()?.as_slice(), raw);
            assert_eq!(
                FingerRecord::new(view.header().raw(), &images)?.raw(),
                raw,
                "{}",
                row.id
            );
        } else {
            let owned = FingerImage::parse(&raw, row.compression.try_into()?, row.depth)?;
            assert_eq!(owned.encode_lds()?.as_slice(), raw);
        }
    }
    Ok(())
}
#[test]
fn corrected_quality_codes_and_acquisition_level_are_preserved() -> TestResult {
    for (id, expected) in [
        (
            "quality_254",
            rmrtd_core::models::finger_record::FingerQuality::NotComputed,
        ),
        (
            "quality_255",
            rmrtd_core::models::finger_record::FingerQuality::ComputationFailed,
        ),
    ] {
        let row = load()?
            .cases
            .into_iter()
            .find(|r| r.id == id)
            .ok_or(TestError::Fixture)?;
        let raw = bytes(&row.input_hex)?;
        let record = FingerRecordView::parse(&raw)?;
        assert_eq!(
            record
                .images()
                .first()
                .ok_or(TestError::Fixture)?
                .quality()?,
            expected
        );
    }
    let row = load()?
        .cases
        .into_iter()
        .find(|r| r.id == "acquisition_35")
        .ok_or(TestError::Fixture)?;
    let raw = bytes(&row.input_hex)?;
    assert_eq!(
        FingerRecordView::parse(&raw)?.header().acquisition_level(),
        35
    );
    Ok(())
}
#[test]
fn single_and_maximum_view_sets_have_complete_unique_ordinals() -> TestResult {
    let row = load()?
        .cases
        .into_iter()
        .find(|r| r.id == "maximum_views")
        .ok_or(TestError::Fixture)?;
    let raw = bytes(&row.input_hex)?;
    let view = FingerRecordView::parse(&raw)?;
    assert_eq!(view.images().len(), 255);
    for (index, image) in view.images().iter().enumerate() {
        assert_eq!(
            usize::from(image.view_number()),
            index.checked_add(1).ok_or(TestError::Fixture)?
        );
    }
    Ok(())
}
