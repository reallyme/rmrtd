// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_proto::{
    CheckStatus, PassportReadEvidence, PassportReadFailure, ReadDiagnosticKind, ReadFailureReason,
    ReadStage, ScanErrorReason,
};
use zeroize::ZeroizeOnDrop;

const EVIDENCE: &[u8] = include_bytes!("../../../vectors/scan/android-evidence-v1.pb");
const FAILURE: &[u8] = include_bytes!("../../../vectors/scan/android-failure-v1.pb");

#[test]
fn android_evidence_round_trips_original_bytes_in_protected_storage()
-> codec_proto::CodecWireResult<()> {
    fn assert_erases<T: ZeroizeOnDrop>() {}
    assert_erases::<PassportReadEvidence>();

    let evidence = codec_proto::decode_protobuf::<PassportReadEvidence>(EVIDENCE)?;
    assert_eq!(evidence.mrz.as_slice(), &[b'A'; 88]);
    assert_eq!(evidence.portrait.as_slice(), &[0, 0xff, 1]);
    assert_eq!(evidence.signer.as_slice(), &[0x30, 0, 0xff]);
    assert_eq!(evidence.cms.as_slice(), &[0x30, 2, 0, 0xff]);
    assert_eq!(evidence.report.hashes.as_known(), Some(CheckStatus::Failed));
    assert_eq!(
        codec_proto::encode_protobuf(&evidence)?.as_slice(),
        EVIDENCE
    );
    Ok(())
}

#[test]
fn android_failure_round_trips_typed_diagnostics() -> codec_proto::CodecWireResult<()> {
    let failure = codec_proto::decode_protobuf::<PassportReadFailure>(FAILURE)?;
    assert_eq!(
        failure.reason.as_known(),
        Some(ReadFailureReason::Transport)
    );
    assert_eq!(
        failure.verification_error.as_known(),
        Some(ScanErrorReason::Unspecified)
    );
    assert_eq!(failure.diagnostic.stage.as_known(), Some(ReadStage::Select));
    assert_eq!(
        failure.diagnostic.kind.as_known(),
        Some(ReadDiagnosticKind::Denied)
    );
    assert_eq!(failure.diagnostic.status_word, 0x6a86);
    assert_eq!(codec_proto::encode_protobuf(&failure)?.as_slice(), FAILURE);
    Ok(())
}
