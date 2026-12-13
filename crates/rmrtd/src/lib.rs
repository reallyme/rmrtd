// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! ICAO travel document parsing, verification, and chip protocols.
//!
//! Each module re-exports the corresponding rMRTD crate, so types used through
//! this facade are identical to the ones used through the component crates.
//! Enable `host-crypto` for OpenSSL-backed verification and truststore support.
//!
//! ```
//! use rmrtd::core::dg::mrz_info::{MrzDocumentType, parse_mrz_text};
//! use rmrtd::types::passport::{DataGroupValidationError, MrzErrorReason};
//!
//! let mrz = parse_mrz_text(concat!(
//!     "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<\n",
//!     "L898902C36UTO7408122F1204159ZE184226B<<<<<10",
//! ))?;
//! assert_eq!(mrz.document_type(), MrzDocumentType::Td3);
//! assert!(matches!(
//!     parse_mrz_text("P<\nINVALID"),
//!     Err(DataGroupValidationError::Mrz(MrzErrorReason::InvalidTextFraming))
//! ));
//! # Ok::<(), DataGroupValidationError>(())
//! ```

#![forbid(unsafe_code)]

/// Deterministic CBOR and DAG-CBOR adapters.
pub use rmrtd_cbor as cbor;
/// Document parsing, chip protocols, and verification policy.
pub use rmrtd_core as core;
/// Cryptographic providers and X.509 adapters.
pub use rmrtd_crypto as crypto;
/// Generated Protocol Buffers contracts.
pub use rmrtd_proto as proto;
/// Validated conversion and issuance wire handling.
pub use rmrtd_proto_codec as proto_codec;
/// Shared domain types and typed errors.
pub use rmrtd_types as types;
