// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::decode_issuance::{IssuanceEncoding, MAX_PROTOBUF_BYTES, MAX_PROTOJSON_BYTES};
use crate::{IssuanceCodecError, IssuanceCodecErrorReason};
use buffa::Message;
use rmrtd_proto::{IssuanceRequest, IssuanceValidationResult};
use std::io;
use zeroize::Zeroizing;

/// Encode an untrusted request for transport. Authentication takes place on the verifier.
pub fn encode_issuance_request(
    encoding: IssuanceEncoding,
    request: &IssuanceRequest,
) -> Result<Zeroizing<Vec<u8>>, IssuanceCodecError> {
    check_message_size(request)?;
    match encoding {
        IssuanceEncoding::Protobuf => encode_binary(request),
        IssuanceEncoding::ProtoJson => encode_json(request),
    }
}

/// Encode the same binary result for both request encodings.
pub fn encode_issuance_result(
    result: &IssuanceValidationResult,
) -> Result<Zeroizing<Vec<u8>>, IssuanceCodecError> {
    encode_binary(result)
}

pub(crate) fn check_message_size(message: &impl Message) -> Result<(), IssuanceCodecError> {
    let size = message
        .try_encoded_len()
        .ok()
        .and_then(|size| usize::try_from(size).ok())
        .ok_or(IssuanceCodecErrorReason::ResourceLimit)?;
    if size > MAX_PROTOBUF_BYTES {
        return Err(IssuanceCodecErrorReason::ResourceLimit.into());
    }
    Ok(())
}

fn encode_binary(message: &impl Message) -> Result<Zeroizing<Vec<u8>>, IssuanceCodecError> {
    codec_proto::encode_protobuf(message).map_err(|_| IssuanceCodecErrorReason::EncodeFailed.into())
}

fn encode_json(request: &IssuanceRequest) -> Result<Zeroizing<Vec<u8>>, IssuanceCodecError> {
    // Measure the generated serialization before writing secrets. A fixed
    // output buffer avoids releasing a previously populated allocation as it grows.
    let mut counter = JsonSize::default();
    if serde_json::to_writer(&mut counter, request).is_err() {
        let reason = if counter.limit_exceeded {
            IssuanceCodecErrorReason::ResourceLimit
        } else {
            IssuanceCodecErrorReason::EncodeFailed
        };
        return Err(reason.into());
    }

    let mut output = Zeroizing::new(Vec::new());
    output
        .try_reserve_exact(counter.bytes)
        .map_err(|_| IssuanceCodecErrorReason::ResourceLimit)?;
    output.resize(counter.bytes, 0);
    let mut destination = output.as_mut_slice();
    serde_json::to_writer(&mut destination, request)
        .map_err(|_| IssuanceCodecErrorReason::EncodeFailed)?;
    if !destination.is_empty() {
        return Err(IssuanceCodecErrorReason::EncodeFailed.into());
    }
    Ok(output)
}

#[derive(Default)]
struct JsonSize {
    bytes: usize,
    limit_exceeded: bool,
}

impl io::Write for JsonSize {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let Some(total) = self
            .bytes
            .checked_add(bytes.len())
            .filter(|total| *total <= MAX_PROTOJSON_BYTES)
        else {
            self.limit_exceeded = true;
            return Err(io::ErrorKind::FileTooLarge.into());
        };
        self.bytes = total;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
