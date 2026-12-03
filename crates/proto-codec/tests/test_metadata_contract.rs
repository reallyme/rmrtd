// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The metadata JSON contract is generated from the protobuf schema.
use buffa::Enumeration;
use rmrtd_core::{
    DataGroupHash, FaceImageFeatures, FaceImageInfo, FaceImageInfoCodes, X509CertificateSummary,
};
use rmrtd_proto::metadata::face_image_features::Value as WireFaceImageFeature;
use thiserror::Error;

#[derive(Debug, Error)]
enum TestErrorReason {
    #[error("schema projection failed")]
    Projection,
}

#[test]
fn metadata_json_retains_names_nulls_numbers_and_order() -> Result<(), TestErrorReason> {
    let face = FaceImageInfo::from_codes(FaceImageInfoCodes {
        expression: 1,
        eye_color: 2,
        face_image_type: 0,
        features: 10,
        hair_color: 4,
        image_color_space: 1,
        image_data_type: 1,
        source_type: 2,
    });
    let encoded = serde_json::to_vec(&face).map_err(|_| TestErrorReason::Projection)?;
    assert_eq!(encoded, br#"{"expression":"Neutral","eye_color":"Blue","face_image_type":"Basic","features":null,"property_mask":10,"hair_color":"Brown","image_color_space":"Rgb24","image_data_type":"Jpeg2000","source_type":"StaticPhotoDigitalCam"}"#);
    let restored: FaceImageInfo =
        serde_json::from_slice(&encoded).map_err(|_| TestErrorReason::Projection)?;
    assert_eq!(restored, face);

    let comparison = DataGroupHash {
        id: "DG1".to_owned(),
        sod_hash_len: 32,
        computed_hash_len: 32,
        is_match: true,
    };
    let encoded = serde_json::to_vec(&comparison).map_err(|_| TestErrorReason::Projection)?;
    assert_eq!(
        encoded,
        br#"{"id":"DG1","sod_hash_len":32,"computed_hash_len":32,"match":true}"#
    );
    let restored: DataGroupHash =
        serde_json::from_slice(&encoded).map_err(|_| TestErrorReason::Projection)?;
    assert!(restored == comparison);
    Ok(())
}

#[test]
fn certificate_summary_uses_the_schema_owned_projection() -> Result<(), TestErrorReason> {
    let summary = X509CertificateSummary {
        fingerprint_sha1: "00".to_owned(),
        issuer_name: "synthetic issuer".to_owned(),
        subject_name: "synthetic subject".to_owned(),
        serial_number: "01".to_owned(),
        signature_algorithm: "1.2.840.10045.4.3.2".to_owned(),
        public_key_algorithm: "1.2.840.10045.2.1".to_owned(),
        not_before: "2026-01-01".to_owned(),
        not_after: "2027-01-01".to_owned(),
        pem: "synthetic".to_owned(),
    };
    let encoded = serde_json::to_vec(&summary).map_err(|_| TestErrorReason::Projection)?;
    assert_eq!(encoded, br#"{"fingerprint_sha1":"00","issuer_name":"synthetic issuer","subject_name":"synthetic subject","serial_number":"01","signature_algorithm":"1.2.840.10045.4.3.2","public_key_algorithm":"1.2.840.10045.2.1","not_before":"2026-01-01","not_after":"2027-01-01","pem":"synthetic"}"#);
    let restored: X509CertificateSummary =
        serde_json::from_slice(&encoded).map_err(|_| TestErrorReason::Projection)?;
    assert!(restored == summary);
    Ok(())
}

#[test]
fn metadata_readers_reject_unknown_fields_and_out_of_range_codes() {
    for encoded in [
        br#"{"expression":"unknown"}"#.as_slice(),
        br#"{"expression":2147483647}"#.as_slice(),
        br#"{"features":"Unspecified"}"#.as_slice(),
        br#"{"property_mask":0,"private_extension":"synthetic"}"#.as_slice(),
    ] {
        assert!(serde_json::from_slice::<FaceImageInfo>(encoded).is_err());
    }
    assert!(serde_json::from_slice::<FaceImageInfoCodes>(br#"{"expression":65536}"#).is_err());
    assert!(serde_json::from_slice::<FaceImageInfoCodes>(br#"{"eye_color":256}"#).is_err());
}

#[test]
fn right_eye_patch_uses_the_correct_wire_name_and_original_bit() -> Result<(), TestErrorReason> {
    let feature = FaceImageFeatures::RightEyePatch;
    assert_eq!(feature.code(), 0x0100);
    assert_eq!(FaceImageFeatures::from_code(0x0100), Some(feature));
    assert_eq!(
        WireFaceImageFeature::from_i32(256),
        Some(WireFaceImageFeature::RightEyePatch)
    );
    assert_eq!(
        WireFaceImageFeature::RightEyePatch.proto_name(),
        "RightEyePatch"
    );

    let face = FaceImageInfo {
        features: Some(feature),
        property_mask: 0x0100,
        ..FaceImageInfo::default()
    };
    let encoded = serde_json::to_value(&face).map_err(|_| TestErrorReason::Projection)?;
    assert_eq!(encoded["features"], "RightEyePatch");
    let decoded: FaceImageInfo =
        serde_json::from_value(encoded).map_err(|_| TestErrorReason::Projection)?;
    assert_eq!(decoded.features, Some(feature));
    Ok(())
}
