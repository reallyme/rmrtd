// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

// Static, bounded legacy fixture builders return Vec. A construction failure
// must fail the test immediately, rather than substitute an invalid fixture.
#[allow(clippy::expect_used)]
fn tlv(tag: &[u8], value: &[u8]) -> Vec<u8> {
    let identifier = tag
        .iter()
        .try_fold(0_u32, |number, byte| {
            number
                .checked_mul(256)
                .and_then(|n| n.checked_add(u32::from(*byte)))
        })
        .expect("fixed test identifier fits u32");
    rmrtd_core::dg::encoding::encode_lds_envelope(identifier, value)
        .expect("bounded static test envelope")
        .to_vec()
}

fn build_iso_payload(image_prefix: &[u8]) -> Vec<u8> {
    let mut image_data = image_prefix.to_vec();
    if image_data.len() < 1024 {
        image_data.resize(1024, 0x00);
    }

    let mut payload = vec![
        0x46, 0x41, 0x43, 0x00, // FAC\0
        0x00, 0x00, 0x00, 0x01, // versionNumber
        0x00, 0x00, 0x00, 0x2E, // lengthOfRecord = 46
        0x00, 0x01, // numberOfFacialImages
        0x00, 0x00, 0x00, 0x1A, // facialRecordDataLength
        0x00, 0x00, // nrFeaturePoints
        0x01, // gender
        0x02, // eyeColor
        0x03, // hairColor
        0x00, 0x00, 0x00, // featureMask
        0x00, 0x00, // expression
        0x00, 0x00, 0x00, // poseAngle
        0x00, 0x00, 0x00, // poseAngleUncertainty
        0x00, // faceImageType
        0x01, // imageDataType
        0x00, 0x80, // imageWidth
        0x00, 0xA0, // imageHeight
        0x00, // imageColorSpace
        0x07, // sourceType
        0x00, 0x09, // deviceType
        0x00, 0x00, // quality
    ];
    payload[35] =
        if image_prefix.starts_with(&[0xff, 0x4f]) || image_prefix.starts_with(&[0, 0, 0, 12]) {
            1
        } else {
            0
        };
    payload.extend_from_slice(&image_data);
    finish_payload(payload)
}

fn build_iso_payload_unpadded(image_prefix: &[u8]) -> Vec<u8> {
    let mut payload = vec![
        0x46, 0x41, 0x43, 0x00, // FAC\0
        0x00, 0x00, 0x00, 0x01, // versionNumber
        0x00, 0x00, 0x00, 0x2E, // lengthOfRecord = 46
        0x00, 0x01, // numberOfFacialImages
        0x00, 0x00, 0x00, 0x1A, // facialRecordDataLength
        0x00, 0x00, // nrFeaturePoints
        0x01, // gender
        0x02, // eyeColor
        0x03, // hairColor
        0x00, 0x00, 0x00, // featureMask
        0x00, 0x00, // expression
        0x00, 0x00, 0x00, // poseAngle
        0x00, 0x00, 0x00, // poseAngleUncertainty
        0x00, // faceImageType
        0x01, // imageDataType
        0x00, 0x80, // imageWidth
        0x00, 0xA0, // imageHeight
        0x00, // imageColorSpace
        0x07, // sourceType
        0x00, 0x09, // deviceType
        0x00, 0x00, // quality
    ];
    payload[35] =
        if image_prefix.starts_with(&[0xff, 0x4f]) || image_prefix.starts_with(&[0, 0, 0, 12]) {
            1
        } else {
            0
        };
    payload.extend_from_slice(image_prefix);
    if payload.len() < 58 {
        payload.resize(58, 0);
    }
    finish_payload(payload)
}

fn build_dg2_with_block_tag(block_tag: [u8; 2], image_prefix: &[u8]) -> Vec<u8> {
    let iso_payload = build_iso_payload(image_prefix);
    build_dg2_from_iso_payload(block_tag, &iso_payload)
}

fn build_dg2_from_iso_payload(block_tag: [u8; 2], iso_payload: &[u8]) -> Vec<u8> {
    let biometric_block = tlv(&block_tag, iso_payload);
    let format = if block_tag == [0x7F, 0x2E] { 0x2A } else { 8 };
    let header = tlv(&[0xA1], &[0x87, 2, 1, 1, 0x88, 2, 0, format]);
    let mut big_value = Vec::with_capacity(header.len() + biometric_block.len());
    big_value.extend_from_slice(&header);
    big_value.extend_from_slice(&biometric_block);
    let biometric_info_group = tlv(&[0x7F, 0x60], &big_value);

    let nr_images = tlv(&[0x02], &[0x01]);
    let mut face_record_value = Vec::with_capacity(nr_images.len() + biometric_info_group.len());
    face_record_value.extend_from_slice(&nr_images);
    face_record_value.extend_from_slice(&biometric_info_group);
    let face_record = tlv(&[0x7F, 0x61], &face_record_value);

    tlv(&[0x75], &face_record)
}

fn build_dg2_from_iso_payload_with_header(
    block_tag: [u8; 2],
    iso_payload: &[u8],
    header_value: &[u8],
) -> Vec<u8> {
    let biometric_block = tlv(&block_tag, iso_payload);
    let header = tlv(&[0xA1], header_value);
    let mut big_value = Vec::with_capacity(header.len() + biometric_block.len());
    big_value.extend_from_slice(&header);
    big_value.extend_from_slice(&biometric_block);
    let biometric_info_group = tlv(&[0x7F, 0x60], &big_value);

    let nr_images = tlv(&[0x02], &[0x01]);
    let mut face_record_value = Vec::with_capacity(nr_images.len() + biometric_info_group.len());
    face_record_value.extend_from_slice(&nr_images);
    face_record_value.extend_from_slice(&biometric_info_group);
    let face_record = tlv(&[0x7F, 0x61], &face_record_value);

    tlv(&[0x75], &face_record)
}

fn build_dg2_with_two_biometric_records(iso_payload: &[u8]) -> Vec<u8> {
    let header = tlv(&[0xA1], &[0x87, 2, 1, 1, 0x88, 2, 0, 8]);
    let biometric_block_1 = tlv(&[0x5F, 0x2E], iso_payload);
    let biometric_block_2 = tlv(&[0x5F, 0x2E], iso_payload);

    let mut big_value_1 = Vec::with_capacity(header.len() + biometric_block_1.len());
    big_value_1.extend_from_slice(&header);
    big_value_1.extend_from_slice(&biometric_block_1);
    let big_1 = tlv(&[0x7F, 0x60], &big_value_1);

    let mut big_value_2 = Vec::with_capacity(header.len() + biometric_block_2.len());
    big_value_2.extend_from_slice(&header);
    big_value_2.extend_from_slice(&biometric_block_2);
    let big_2 = tlv(&[0x7F, 0x60], &big_value_2);

    let nr_images = tlv(&[0x02], &[0x02]);
    let mut face_record_value = Vec::with_capacity(nr_images.len() + big_1.len() + big_2.len());
    face_record_value.extend_from_slice(&nr_images);
    face_record_value.extend_from_slice(&big_1);
    face_record_value.extend_from_slice(&big_2);
    let face_record = tlv(&[0x7F, 0x61], &face_record_value);
    tlv(&[0x75], &face_record)
}

fn build_iso39794_payload(image_prefix: &[u8]) -> Vec<u8> {
    let mut image_data = image_prefix.to_vec();
    if image_data.len() < 1024 {
        image_data.resize(1024, 0x00);
    }

    let code =
        if image_prefix.starts_with(&[0xff, 0x4f]) || image_prefix.starts_with(&[0, 0, 0, 12]) {
            3
        } else {
            2
        };
    let information = tlv(&[0xa1], &tlv(&[0xa0], &tlv(&[0x80], &[code])));
    let image = tlv(&[0xa0], &[tlv(&[0x80], &image_data), information].concat());
    let image_choice = tlv(&[0xa0], &image);
    let representation = tlv(
        &[0x30],
        &[tlv(&[0x80], &[0]), tlv(&[0xa1], &image_choice)].concat(),
    );
    let version = [tlv(&[0x80], &[3]), tlv(&[0x81], &[7, 0xe3])].concat();
    let version_ctx = tlv(&[0xa0], &version);
    let representations_ctx = tlv(&[0xa1], &representation);

    let mut app5_value = Vec::with_capacity(version_ctx.len() + representations_ctx.len());
    app5_value.extend_from_slice(&version_ctx);
    app5_value.extend_from_slice(&representations_ctx);
    let app5 = tlv(&[0x65], &app5_value);
    tlv(&[0xA1], &app5)
}

fn deeply_nested_tlv_with_root(root_tag: u8, wrappers: usize) -> Vec<u8> {
    let mut node = tlv(&[0x04], &[]);
    for _ in 0..wrappers {
        node = tlv(&[0xA0], &node);
    }
    tlv(&[root_tag], &node)
}

#[path = "dg2_conformance_tests/test_cases_1.rs"]
mod cases_1;
#[path = "dg2_conformance_tests/test_cases_2.rs"]
mod cases_2;

// The static image fixtures have one FAC image; all dynamic lengths use checked conversion.
#[allow(clippy::expect_used)]
fn finish_payload(mut payload: Vec<u8>) -> Vec<u8> {
    payload[4..8].copy_from_slice(b"010\0");
    let length = u32::try_from(payload.len()).expect("bounded static FAC fixture");
    payload[8..12].copy_from_slice(&length.to_be_bytes());
    let block = length
        .checked_sub(14)
        .expect("static FAC header is present");
    payload[14..18].copy_from_slice(&block.to_be_bytes());
    payload
}
