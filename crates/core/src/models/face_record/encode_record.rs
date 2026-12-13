// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{FaceRecord, FaceRecordView};
use crate::dg::biometric::{
    BiometricDataBlockDecoder, BiometricDataBlockEncoder, BiometricFormat, BiometricTemplateView,
    DecodedBiometricBlock,
};
use crate::dg::encoding::LdsEncode;
use crate::errors::BiometricErrorReason;
use crate::memory::SensitiveBytes;
pub struct FaceRecordCodec;
impl BiometricDataBlockDecoder for FaceRecordCodec {
    type Output = FaceRecord;
    fn decode(
        &self,
        record: &BiometricTemplateView<'_>,
        _index: u8,
    ) -> Result<DecodedBiometricBlock<FaceRecord>, BiometricErrorReason> {
        if record.format() != BiometricFormat::Face19794 {
            return Err(BiometricErrorReason::EncodingMismatch);
        }
        let face =
            FaceRecord::parse(record.data()).map_err(|_| BiometricErrorReason::DecoderRejected)?;
        Ok(DecodedBiometricBlock::new(face, record.data().len()))
    }
}
impl BiometricDataBlockEncoder<FaceRecord> for FaceRecordCodec {
    fn format(&self) -> BiometricFormat {
        BiometricFormat::Face19794
    }
    fn encode(&self, value: &FaceRecord) -> Result<SensitiveBytes, BiometricErrorReason> {
        // An evidence owner can preserve a malformed record. Construction
        // through this codec requires the selected facial record profile.
        FaceRecordView::parse(value.raw()).map_err(|_| BiometricErrorReason::DecoderRejected)?;
        value
            .encode_lds()
            .map_err(|_| BiometricErrorReason::DecoderRejected)
    }
}
