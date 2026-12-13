// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Bounded DER capabilities. Schemas must select tagging and field policies explicitly.
#[path = "encode.rs"]
mod encoding;
#[path = "define_error.rs"]
mod error;
#[path = "parse_fields.rs"]
mod fields;
#[path = "parse_scalar.rs"]
mod scalar;
#[path = "parse_tag.rs"]
mod tag;
#[path = "parse_value.rs"]
mod value;
pub use encoding::{
    TaggingMode, encode_boolean, encode_integer, encode_octet_boolean, encode_octet_integer,
    encode_sequence, encode_tagged, encode_value,
};
pub use error::{Asn1Error, Asn1ErrorReason};
pub use fields::{TaggedFields, UnknownFieldPolicy};
pub use tag::{Tag, TagClass, TagForm};
pub use value::{DerValue, MAX_INTEGER_BYTES, SignedInteger};
