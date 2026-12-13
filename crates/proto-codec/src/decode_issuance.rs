// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#[cfg(feature = "host-crypto")]
use codec_proto::generated::proto::reallyme::codec::v1::CodecErrorReason;
#[cfg(feature = "host-crypto")]
use rmrtd_proto::{IssuanceErrorReason, IssuanceRequest};

// Envelope limits bound allocations before decoding. The passport validator
// applies its separate, smaller limits to individual evidence and the session.
pub(crate) const MAX_PROTOBUF_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_PROTOJSON_BYTES: usize = 6 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IssuanceEncoding {
    Protobuf,
    ProtoJson,
}

#[cfg(feature = "host-crypto")]
pub(crate) fn decode_request(
    encoding: IssuanceEncoding,
    input: &[u8],
) -> Result<IssuanceRequest, IssuanceErrorReason> {
    let limit = match encoding {
        IssuanceEncoding::Protobuf => MAX_PROTOBUF_BYTES,
        IssuanceEncoding::ProtoJson => MAX_PROTOJSON_BYTES,
    };
    if input.len() > limit {
        return Err(IssuanceErrorReason::ResourceLimit);
    }
    match encoding {
        IssuanceEncoding::Protobuf => codec_proto::decode_protobuf(input),
        IssuanceEncoding::ProtoJson => codec_proto::decode_json(input),
    }
    .map_err(|error| match error.reason() {
        CodecErrorReason::CODEC_ERROR_REASON_BOUNDARY_RESOURCE_LIMIT_EXCEEDED => {
            IssuanceErrorReason::ResourceLimit
        }
        _ => IssuanceErrorReason::MalformedRequest,
    })
}
