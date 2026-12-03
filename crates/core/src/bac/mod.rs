// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Explicit legacy BAC access, independent of hardware and secure-messaging framing.
#[path = "encode_apdu.rs"]
mod apdu;
#[path = "define_error.rs"]
mod error;
#[path = "parse_key.rs"]
mod key;
#[path = "establish_protocol.rs"]
mod protocol;
pub use apdu::{BacRetryPolicy, BacTransport};
pub use error::{BacDeniedError, BacErrorReason, BacKeyError, BacStage, BacTransportErrorReason};
pub use key::{BacAlgorithm, BacKey, BacKeySpec, MAX_BAC_DOCUMENT_NUMBER_BYTES};
pub use protocol::{
    BacPending, BacPolicy, BacSession, BacStaticKeys, bac_initial_counter, establish_bac,
};
