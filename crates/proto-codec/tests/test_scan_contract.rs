// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_proto::{
    ActiveAuthenticationStatus, AuthenticationKeyStatus, CheckStatus, PassportScanReport,
    ScanErrorReason,
};

const SCAN_REPORT: &[u8] = include_bytes!("../../../vectors/scan/scan-report-v1.pb");

#[test]
fn native_scan_report_matches_the_cross_language_fixture() {
    let report = PassportScanReport {
        structure: CheckStatus::Verified.into(),
        signature: CheckStatus::Verified.into(),
        hashes: CheckStatus::Failed.into(),
        issuer: CheckStatus::Verified.into(),
        active_authentication_key: AuthenticationKeyStatus::Absent.into(),
        chip_authentication_key: AuthenticationKeyStatus::Absent.into(),
        active_authentication: ActiveAuthenticationStatus::UnsupportedAlgorithm.into(),
        error: ScanErrorReason::IntegrityFailure.into(),
    };
    let decoded = codec_proto::decode_protobuf::<PassportScanReport>(SCAN_REPORT);
    assert_eq!(decoded.ok().as_ref(), Some(&report));
    let encoded = codec_proto::encode_protobuf(&report);
    assert_eq!(
        encoded.ok().as_deref().map(Vec::as_slice),
        Some(SCAN_REPORT)
    );
}
