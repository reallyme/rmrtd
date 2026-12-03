// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::{CborError, CborErrorReason, CborValue};
use zeroize::Zeroizing;

/// Decode the supported DAG-CBOR profile into values that erase owned data on drop.
pub fn decode_dag_cbor(bytes: &[u8]) -> Result<CborValue, CborError> {
    codec_cbor::decode_dag_cbor(bytes).map_err(map_error)
}

/// Keep encoded passport data protected after the shared codec transfers ownership.
pub fn encode_dag_cbor(value: &CborValue) -> Result<Zeroizing<Vec<u8>>, CborError> {
    codec_cbor::encode_dag_cbor(value)
        .map(Zeroizing::new)
        .map_err(map_error)
}

/// Hash exact bytes; callers choose whether a block first requires CBOR validation.
pub fn compute_cid_dag_cbor(bytes: &[u8]) -> String {
    codec_cbor::compute_cid_dag_cbor(bytes)
}

/// Validate canonical CBOR and CID spelling before reporting a matching content ID.
pub fn verify_dag_cbor_cid(cid: &str, bytes: &[u8]) -> Result<(bool, String, String), CborError> {
    let result = codec_cbor::verify_dag_cbor_cid(cid, bytes).map_err(map_error)?;
    let (status, expected, actual) = result.into_parts();
    Ok((
        status == codec_cbor::CidVerificationStatus::Match,
        expected,
        actual,
    ))
}

fn map_error(error: codec_cbor::CborError) -> CborError {
    use codec_cbor::CborError as Source;
    let reason = match error {
        Source::TrailingBytes => CborErrorReason::TrailingData,
        Source::UnexpectedEnd | Source::TruncatedArgument | Source::TruncatedBytes => {
            CborErrorReason::Truncated
        }
        Source::NonCanonicalInteger => CborErrorReason::NonMinimal,
        Source::IntegerOutOfRange => CborErrorReason::IntegerRange,
        Source::InvalidUtf8 => CborErrorReason::Utf8,
        Source::MapKeyMustBeString => CborErrorReason::MapKeyType,
        Source::DuplicateMapKey | Source::MapKeysOutOfOrder => CborErrorReason::MapOrder,
        Source::InputTooLarge | Source::OutputTooLarge | Source::LengthTooLarge => {
            CborErrorReason::SizeLimit
        }
        Source::DepthExceeded => CborErrorReason::DepthLimit,
        Source::NodeLimitExceeded | Source::ContainerEntriesExceeded => CborErrorReason::NodeLimit,
        Source::ContainerLengthExceedsInput => CborErrorReason::ContainerLength,
        Source::OffsetOverflow => CborErrorReason::ArithmeticOverflow,
        Source::DisallowedSimpleValue { .. }
        | Source::DisallowedMajorType { .. }
        | Source::UnsupportedAdditionalInfo => CborErrorReason::UnsupportedType,
        _ => CborErrorReason::DependencyProfile,
    };
    CborError(reason)
}
