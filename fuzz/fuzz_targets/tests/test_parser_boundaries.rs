// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#![no_main]
use libfuzzer_sys::fuzz_target;
use rmrtd_core::dg::encoding::LdsEncode;
use rmrtd_core::parsing::ber_tlv::{parse_tlv_exact, validate_nested_tlv_der_strict};

fuzz_target!(|data: &[u8]| {
    let _ = rmrtd_crypto::primitives::PublicKeyInfoView::parse(data);
    let _ = rmrtd_crypto::primitives::EcdsaSignatureView::from_der(data, &[255; 32]);
    let _ = rmrtd_crypto::primitives::EcdsaSignatureView::from_raw(data, &[255; 32]);
    let _ = rmrtd_crypto::primitives::UncompressedPointView::parse(data, &[255; 32]);
    let _ = rmrtd_crypto::primitives::recover_partial_message(
        data,
        rmrtd_crypto::primitives::DigestAlgorithm::Sha256,
    );
    let _ = rmrtd_crypto::primitives::unpad_method2(
        data,
        rmrtd_crypto::primitives::PaddingBlock::Aes16,
    );
    if data.len() <= 4096 {
        let _ = rmrtd_crypto::primitives::ValidatedPublicKeyInfo::parse(data);
        let _ = rmrtd_crypto::primitives::pad_method2(
            data,
            rmrtd_crypto::primitives::PaddingBlock::Des8,
        );
    }
    if let Ok(crls) = rmrtd_core::sod::signed_data::HostCmsCrls::new(&[data], 7200) {
        let _ = rmrtd_core::sod::signed_data::CmsRevocationProvider::check(
            &crls,
            include_bytes!("../../../vectors/cms/rsa_dsc.der"),
            include_bytes!("../../../vectors/cms/csca.der"),
            1_783_036_800,
        );
    }
    if let Ok(cms) = rmrtd_core::sod::signed_data::SignedData::parse(data) {
        let _ = cms.encode_lds();
        let _ = cms.encode_sod();
        if let Ok(view) = cms.view() {
            let _ = view.signed_attributes_der();
            let _ = view.verify_signature(
                &rmrtd_core::sod::signed_data::HostCmsCrypto,
                rmrtd_core::sod::signed_data::CmsPolicy::allow_older_sod_profiles(),
            );
        }
    }
    let _ = rmrtd_core::sod::signed_data::SignedData::parse_sod(data);
    let _ = rmrtd_core::security::card_security::CardSecurity::parse(data);
    if let Ok(lds) = rmrtd_core::sod::lds::LdsSecurityObject::parse(data) {
        let _ = lds.encode_lds();
        if let Ok(view) = lds.view() {
            let _ = view.verify_data_groups(&[(1, data)]);
        }
    }

    if let Ok(entry) = rmrtd_core::security::infos::SecurityInfoView::parse(data) {
        let _ = entry.domain();
        let _ = entry.public_key_bits();
        let _ = entry.file_reference();
        let _ = entry.check_algorithms_and_key(
            rmrtd_core::security::infos::SecurityInfoPolicy::default(),
            &rmrtd_core::security::infos::StandardDomainRegistry,
        );
    }
    if let Ok(group) = rmrtd_core::security::infos::SecurityInfos::parse(data) {
        let _ = group.encode_lds();
        let _ = group.encode_canonical();
        let _ = group.encode_dg14();
    }
    let _ = rmrtd_core::security::CardAccess::parse(data);
    let _ = rmrtd_core::pace::PaceInfo::create_from_der(data);
    for agreement in [
        rmrtd_core::security::infos::Agreement::Dh,
        rmrtd_core::security::infos::Agreement::Ecdh,
    ] {
        let _ = rmrtd_core::security::infos::DomainParametersView::parse(data, agreement);
    }
    let _ = rmrtd_core::models::face_record::FaceRecordView::parse(data);
    if let Ok(record) = rmrtd_core::models::face_record::FaceRecordView::read(data) {
        let _ = record.validate_declared_length();
        let _ = record.validate_metadata();
    }
    if let Ok(record) = rmrtd_core::models::face_record::FaceRecord::parse(data) {
        let _ = record.encode_lds();
        if let Ok(view) = record.view() {
            for image in view.images() {
                let _ = image.inspect(
                    rmrtd_core::models::image_inspection::ImageInspectionPolicy::default(),
                );
            }
        }
    }
    let _ = rmrtd_core::models::face_record::FaceImageView::parse(data);
    let _ = rmrtd_core::models::face_record::FaceImageHeader::parse(data);
    let _ = rmrtd_core::models::face_record::LandmarkView::parse(data);
    if let Ok(tlv) = parse_tlv_exact(data) {
        let _ = rmrtd_core::dg::encoding::encode_lds_envelope(tlv.tag, tlv.value);
    }
    if let Ok(mrz) = rmrtd_core::dg::mrz_info::parse_mrz(data) {
        let _ = mrz.encode_dg1();
    }
    let _ = rmrtd_core::dg::dg1::validate_dg1(data);
    let _ = rmrtd_core::parse_data_group(data);
    if let Ok(group) = rmrtd_core::dg::biometric::BiometricDataGroup::parse(data) {
        let _ = group.encode_lds();
        let _ = group.encode_normalized();
    }
    for kind in [
        rmrtd_core::dg::biometric::BiometricKind::Face,
        rmrtd_core::dg::biometric::BiometricKind::Finger,
        rmrtd_core::dg::biometric::BiometricKind::Iris,
    ] {
        let _ = rmrtd_core::dg::biometric::BiometricGroupView::parse(data, kind);
        if let Ok(record) = rmrtd_core::dg::biometric::BiometricTemplate::parse(data, kind) {
            let _ = record.encode_lds();
            let _ = record.encode_normalized();
        }
        let _ = rmrtd_core::dg::biometric::StandardBiometricHeaderView::parse(data, kind);
    }
    let _ = rmrtd_core::models::image_inspection::inspect_image(
        data,
        rmrtd_core::models::image_inspection::ImageInspectionPolicy::default(),
    );
    if let Ok(image) = rmrtd_core::dg::displayed_images::DisplayedImage::parse(data) {
        let _ = image.encode_lds();
        let _ = image.record_length();
    }
    if let Ok(images) = rmrtd_core::dg::dg5::validate_dg5(data) {
        let _ = images.encode_lds();
    }
    if let Ok(images) = rmrtd_core::dg::dg7::validate_dg7(data) {
        let _ = images.encode_lds();
    }
    if let Ok(details) = rmrtd_core::dg::dg11::validate_dg11(data) {
        let _ = details.details().encode_normalized();
    }
    if let Ok(details) = rmrtd_core::dg::dg12::validate_dg12(data) {
        let _ = details.details().encode_normalized();
    }
    let _ = validate_nested_tlv_der_strict(data, 32);
    let _ = rmrtd_core::parse_claims_cbor(data);
    let _ = rmrtd_core::decode_oid_der(data);
    if let Ok(value) = rmrtd_core::parsing::asn1::DerValue::parse(data) {
        let _ = value.boolean();
        let _ = value.octet_boolean();
        let _ = value
            .integer()
            .and_then(rmrtd_core::parsing::asn1::SignedInteger::to_i64);
        let _ = value
            .octet_integer()
            .and_then(rmrtd_core::parsing::asn1::SignedInteger::to_i32);
        if let Ok(values) = value.sequence() {
            let _ = rmrtd_core::parsing::asn1::encode_sequence(&values);
        }
        let _ = rmrtd_core::parsing::asn1::TaggedFields::parse(
            value,
            &[],
            rmrtd_core::parsing::asn1::UnknownFieldPolicy::Preserve,
        );
    }
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = rmrtd_core::dg::mrz_info::parse_mrz_text(text);
    }
});
