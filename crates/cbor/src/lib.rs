// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

#[path = "define_error.rs"]
mod error;
#[path = "encode_profile.rs"]
mod profile;

pub use codec_cbor::{CborValue, ContentHash, DAG_CBOR_CODEC, is_valid_cid_string, try_parse_cid};
pub use error::{CborError, CborErrorReason};
pub use profile::{compute_cid_dag_cbor, decode_dag_cbor, encode_dag_cbor, verify_dag_cbor_cid};

#[path = "define_limits.rs"]
mod define_limits;
pub use define_limits::{MAX_CBOR_BYTES, MAX_CBOR_DEPTH, MAX_CBOR_NODES};
