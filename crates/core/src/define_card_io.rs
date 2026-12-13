// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Bounded card transport, linear session ownership and erasing evidence I/O.
#![forbid(unsafe_code)]
#[path = "card_io/bind_protocol.rs"]
mod bridge;
#[path = "card_io/store_fragments.rs"]
mod cache;
#[path = "card_io/manage_channel.rs"]
mod channel;
#[path = "card_io/encode_command.rs"]
mod command;
#[path = "card_io/manage_connection.rs"]
mod connection;
#[path = "card_io/define_error.rs"]
mod error;
#[path = "card_io/collect_evidence.rs"]
mod evidence;
#[path = "card_io/exchange.rs"]
mod exchange;
#[path = "card_io/define_file.rs"]
mod file;
#[path = "card_io/read_files.rs"]
mod filesystem;
#[path = "card_io/read_binary.rs"]
mod read_binary;
#[path = "card_io/read_plan.rs"]
mod read_plan;
pub use read_plan::ReadBinaryPlan;
#[path = "card_io/exchange_transport.rs"]
mod transport;

pub use bridge::{CardProtocol, ProtocolConnection, ProtocolLink};
pub use cache::{FragmentCache, MissingRange};
pub use channel::{CardChannel, CardChannelKind};
pub use command::{CardCommand, CommandDelivery, ExchangeRecovery};
pub use connection::{CardConnection, CardConnectionState, CardSnapshot};
pub use error::{CardError, CardErrorReason, CardStage, CardStatus, EvidenceSourceErrorReason};
pub use evidence::{EvidenceCursor, EvidenceSource, EvidenceStore};
pub use exchange::CardResponse;
use file::FileState;
pub use file::{CardFile, CardScope, FileAddressing, FileExtent};
pub use transport::{
    CardCapabilities, CardControl, CardEvent, CardInterruption, CardOutcome, CardTransport,
    CardTransportErrorReason,
};
pub const MAX_CARD_FILE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_CARD_COMMAND_BYTES: usize = 65_544;
pub const MAX_CARD_RESPONSE_BYTES: usize = 65_538;
pub const MAX_CARD_EXCHANGES: usize = 1024;
pub(crate) const SHORT_DATA_BYTES: usize = 255;
pub(crate) const SHORT_EXPECTED_BYTES: u32 = 256;
pub(crate) const STATUS_BYTES: usize = 2;

pub(crate) const SHORT_CARD_COMMAND_BYTES: usize = 261;
pub(crate) const SHORT_CARD_RESPONSE_BYTES: usize = 258;
pub(crate) const DEFAULT_SEGMENT_BYTES: usize = 220;
pub(crate) const DEFAULT_EXCHANGE_BUDGET: usize = 64;
pub(crate) const COMMAND_ENCODING_OVERHEAD: usize = 9;

/// Bounded progress per file-read call; callers continue using the returned count.
pub const MAX_CARD_READ_BYTES: usize = 4096;
