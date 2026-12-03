// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    CardErrorReason as R, CardStage, MAX_CARD_COMMAND_BYTES, MAX_CARD_EXCHANGES,
    MAX_CARD_RESPONSE_BYTES,
};
use thiserror::Error;
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum CardTransportErrorReason {
    #[error("transport unavailable")]
    Unavailable,
    #[error("card disconnected")]
    Disconnected,
    #[error("delivery outcome unknown")]
    Delivery,
    #[error("operation cancelled")]
    Cancelled,
    #[error("operation timed out")]
    TimedOut,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum CardInterruption {
    #[error("operation cancelled")]
    Cancelled,
    #[error("deadline elapsed")]
    Deadline,
    #[error("trusted monotonic clock unavailable")]
    Clock,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardOutcome {
    Received,
    Failed,
    Opened,
    Closed,
}
/// Deliberately limited diagnostic vocabulary: no command, response, identifiers,
/// lengths, offsets, keys or certificate/session evidence can enter an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CardEvent {
    pub stage: CardStage,
    pub protected: bool,
    pub outcome: CardOutcome,
}
pub trait CardControl {
    /// Adapters enforce the same deadline/cancellation during blocking I/O.
    /// A post-I/O check prevents success after cancellation or clock failure.
    fn check(&mut self) -> Result<(), CardInterruption>;
    fn observe(&mut self, event: CardEvent);
}
/// Own native handles and clear retained identity material on destruction.
/// Opening establishes a fresh physical activation; close must be idempotent.
/// Implementations run off UI/binder threads, enforce in-flight cancellation and
/// never retain/log borrowed wire buffers. No RF or managed runtime is assumed.
pub trait CardTransport: zeroize::ZeroizeOnDrop {
    fn open(&mut self, control: &mut dyn CardControl) -> Result<(), CardTransportErrorReason>;
    fn transmit(
        &mut self,
        command: &[u8],
        response: &mut [u8],
        control: &mut dyn CardControl,
    ) -> Result<usize, CardTransportErrorReason>;
    fn close(&mut self) -> Result<(), CardTransportErrorReason>;
}
/// Caller-established intersection of peer indications and physical I/O limits.
/// Extended/chained capability must be established out of band, not inferred
/// from a failed delivery (ICAO 9303-10 3.6.4/3.6.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CardCapabilities {
    pub(super) command_bytes: usize,
    pub(super) response_bytes: usize,
    pub(super) extended: bool,
    pub(super) chaining: bool,
    pub(super) segment_bytes: usize,
    pub(super) exchanges: usize,
}
impl CardCapabilities {
    pub fn new(
        command_bytes: usize,
        response_bytes: usize,
        extended: bool,
        chaining: bool,
        segment_bytes: usize,
        exchanges: usize,
    ) -> Result<Self, R> {
        if !(4..=MAX_CARD_COMMAND_BYTES).contains(&command_bytes)
            || !(2..=MAX_CARD_RESPONSE_BYTES).contains(&response_bytes)
            || !(1..=crate::security::secure_messaging::MAX_COMMAND_DATA_BYTES)
                .contains(&segment_bytes)
            || !(1..=MAX_CARD_EXCHANGES).contains(&exchanges)
        {
            return Err(R::Limits);
        }
        if !extended
            && (command_bytes > super::SHORT_CARD_COMMAND_BYTES
                || response_bytes > super::SHORT_CARD_RESPONSE_BYTES
                || segment_bytes > super::SHORT_DATA_BYTES)
        {
            return Err(R::Limits);
        }
        Ok(Self {
            command_bytes,
            response_bytes,
            extended,
            chaining,
            segment_bytes,
            exchanges,
        })
    }
    pub fn short() -> Self {
        Self {
            command_bytes: super::SHORT_CARD_COMMAND_BYTES,
            response_bytes: super::SHORT_CARD_RESPONSE_BYTES,
            extended: false,
            chaining: false,
            segment_bytes: super::DEFAULT_SEGMENT_BYTES,
            exchanges: super::DEFAULT_EXCHANGE_BUDGET,
        }
    }
    pub fn maximum_command_bytes(self) -> usize {
        self.command_bytes
    }
    pub fn maximum_response_bytes(self) -> usize {
        self.response_bytes
    }
}
pub(super) struct Endpoint<T: CardTransport> {
    transport: T,
    pub(super) capabilities: CardCapabilities,
    pub(super) ready: bool,
    released: bool,
    pub(super) exchanges: u64,
    pub(super) failure: Option<R>,
    operation_limit: Option<u64>,
}
impl<T: CardTransport> Endpoint<T> {
    pub(super) fn open(
        transport: T,
        capabilities: CardCapabilities,
        control: &mut dyn CardControl,
    ) -> Result<Self, R> {
        let mut endpoint = Self {
            transport,
            capabilities,
            ready: false,
            released: false,
            exchanges: 0,
            failure: None,
            operation_limit: None,
        };
        control.check()?;
        endpoint.transport.open(control)?;
        control.check()?;
        endpoint.ready = true;
        control.observe(CardEvent {
            stage: CardStage::Open,
            protected: false,
            outcome: CardOutcome::Opened,
        });
        Ok(endpoint)
    }
    pub(super) fn raw(
        &mut self,
        command: &[u8],
        response: &mut [u8],
        stage: CardStage,
        control: &mut dyn CardControl,
    ) -> Result<usize, R> {
        let protected = command.first().is_some_and(|v| v & 0x0c == 0x0c);
        let result = (|| {
            if !self.ready {
                return Err(R::Closed);
            }
            if !(4..=self.capabilities.command_bytes).contains(&command.len())
                || response.len() > self.capabilities.response_bytes
            {
                return Err(R::Bounds);
            }
            if command.len() > 5 && command.get(4) == Some(&0) && !self.capabilities.extended {
                return Err(R::Unsupported);
            }
            let envelope =
                crate::security::secure_messaging::CommandApduView::parse_transport(command)?;
            // ICAO 9303-10 3.6.5: GA links protocol messages; chaining any
            // other instruction requires an explicit chip indication.
            if envelope.header()[0] == 0x10
                && envelope.header()[1] != 0x86
                && !self.capabilities.chaining
            {
                return Err(R::Unsupported);
            }
            let maximum_data = usize::try_from(envelope.expected_length().map_or(0, |v| v.value()))
                .map_err(|_| R::Arithmetic)?;
            if self
                .operation_limit
                .is_some_and(|limit| self.exchanges >= limit)
            {
                return Err(R::Budget);
            }
            control.check()?;
            let size = self.transport.transmit(command, response, control)?;
            control.check()?;
            if !(2..=response.len()).contains(&size) {
                return Err(R::Structure);
            }
            if size.checked_sub(super::STATUS_BYTES).ok_or(R::Structure)? > maximum_data {
                return Err(R::Bounds);
            }
            self.exchanges = self.exchanges.checked_add(1).ok_or(R::Arithmetic)?;
            Ok(size)
        })();
        control.observe(CardEvent {
            stage,
            protected,
            outcome: if result.is_ok() {
                CardOutcome::Received
            } else {
                CardOutcome::Failed
            },
        });
        if let Err(reason) = result {
            self.fail(reason);
        }
        result
    }
    pub(super) fn start_operation(&mut self) -> Result<bool, R> {
        if self.operation_limit.is_some() {
            return Ok(false);
        }
        let limit = self
            .exchanges
            .checked_add(u64::try_from(self.capabilities.exchanges).map_err(|_| R::Arithmetic)?)
            .ok_or(R::Arithmetic)?;
        self.operation_limit = Some(limit);
        Ok(true)
    }
    pub(super) fn end_operation(&mut self, owned: bool) {
        if owned {
            self.operation_limit = None;
        }
    }
    pub(super) fn close(&mut self) -> Result<(), R> {
        self.ready = false;
        if self.released {
            return Ok(());
        }
        self.released = true;
        self.transport.close().map_err(R::Transport)
    }
    pub(super) fn fail(&mut self, reason: R) {
        if self.failure.is_none() {
            self.failure = Some(reason);
        }
        self.stop();
    }
    pub(super) fn stop(&mut self) {
        let _ = self.close();
    }
}
impl<T: CardTransport> Drop for Endpoint<T> {
    fn drop(&mut self) {
        self.stop();
    }
}
