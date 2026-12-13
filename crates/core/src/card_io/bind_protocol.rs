// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::transport::Endpoint;
use super::{
    CardChannel, CardChannelKind, CardConnection, CardControl, CardError, CardErrorReason as R,
    CardInterruption, CardScope, CardStage, CardTransport, CardTransportErrorReason,
};
use crate::{
    active_authentication::{AaTransport, AaTransportErrorReason},
    bac::{BacTransport, BacTransportErrorReason},
    chip_authentication::{CaTransport, CaTransportErrorReason},
    pace::{PaceTransport, PaceTransportErrorReason},
    terminal_authentication::{TaTransport, TaTransportErrorReason},
};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardProtocol {
    Bac,
    Pace,
    ChipAuthentication,
    TerminalAuthentication,
    ActiveAuthentication,
}
/// A consuming handoff prevents file I/O and protocol I/O from sharing a channel
/// concurrently. Abandonment closes the physical activation.
///
/// ```compile_fail
/// use rmrtd_core::card_io::{CardConnection,CardTransport,CardProtocol};
/// fn reuse<T:CardTransport>(c:CardConnection<T>){let _=c.begin_protocol(CardProtocol::Pace);let _=c.snapshot();}
/// ```
pub struct ProtocolConnection<T: CardTransport> {
    connection: CardConnection<T>,
    protocol: CardProtocol,
    taken: bool,
    issued: bool,
    started: u64,
}
impl<T: CardTransport> CardConnection<T> {
    pub fn begin_protocol(
        self,
        protocol: CardProtocol,
    ) -> Result<ProtocolConnection<T>, CardError> {
        self.require_ready()
            .map_err(|r| CardStage::Protocol.failure(r))?;
        let allowed = match protocol {
            CardProtocol::Bac => self.scope == Some(CardScope::Emrtd) && self.owner.is_none(),
            CardProtocol::Pace => self.scope.is_some(),
            CardProtocol::ChipAuthentication => {
                self.scope == Some(CardScope::Emrtd) && self.owner.is_some()
            }
            CardProtocol::TerminalAuthentication => {
                self.scope == Some(CardScope::Emrtd)
                    && self.owner.as_ref().is_some_and(|v| {
                        matches!(
                            v.kind(),
                            CardChannelKind::ConfirmedChip | CardChannelKind::VerifiedChip
                        )
                    })
            }
            CardProtocol::ActiveAuthentication => false,
        };
        if !allowed {
            return Err(CardStage::Protocol.failure(R::State));
        }
        let started = self.endpoint.exchanges;
        Ok(ProtocolConnection {
            connection: self,
            protocol,
            taken: false,
            issued: false,
            started,
        })
    }
}
impl<T: CardTransport> ProtocolConnection<T> {
    pub fn failure_reason(&self) -> Option<R> {
        self.connection.endpoint.failure
    }
    pub fn take_previous(&mut self) -> Result<Option<CardChannel>, R> {
        if self.taken {
            return Err(R::State);
        }
        self.taken = true;
        self.connection.file = None;
        Ok(self.connection.owner.take())
    }
    pub fn transport<'a>(
        &'a mut self,
        control: &'a mut dyn CardControl,
    ) -> Result<ProtocolLink<'a, T>, R> {
        if !self.taken || self.issued {
            return Err(R::State);
        }
        self.issued = true;
        self.connection.require_ready()?;
        Ok(ProtocolLink::new(
            &mut self.connection.endpoint,
            self.protocol,
            control,
        ))
    }
    pub fn finish(mut self, mut owner: CardChannel) -> Result<CardConnection<T>, CardError> {
        let valid = match self.protocol {
            CardProtocol::Bac => owner.kind() == CardChannelKind::Bac,
            CardProtocol::Pace => owner.kind() == CardChannelKind::Pace,
            CardProtocol::ChipAuthentication => matches!(
                owner.kind(),
                CardChannelKind::ChipAgreement
                    | CardChannelKind::ConfirmedChip
                    | CardChannelKind::VerifiedChip
            ),
            CardProtocol::TerminalAuthentication => owner.kind() == CardChannelKind::Terminal,
            CardProtocol::ActiveAuthentication => false,
        };
        if !self.taken
            || !self.issued
            || self.connection.endpoint.exchanges <= self.started
            || !valid
            || !self.connection.endpoint.ready
        {
            return Err(CardStage::Protocol.failure(R::State));
        }
        if owner.channel().is_defunct() {
            return Err(CardStage::Protocol.failure(R::State));
        }
        self.connection.owner = Some(owner);
        self.connection.file = None;
        Ok(self.connection)
    }
}
/// This link performs exactly one physical exchange per protocol request. It
/// neither unwraps nor retries: the selected protocol owns SM and its policy.
pub struct ProtocolLink<'a, T: CardTransport> {
    endpoint: &'a mut Endpoint<T>,
    control: &'a mut dyn CardControl,
    protocol: CardProtocol,
    remaining: usize,
}
impl<'a, T: CardTransport> ProtocolLink<'a, T> {
    pub(super) fn new(
        endpoint: &'a mut Endpoint<T>,
        protocol: CardProtocol,
        control: &'a mut dyn CardControl,
    ) -> Self {
        let remaining = endpoint.capabilities.exchanges;
        Self {
            endpoint,
            control,
            protocol,
            remaining,
        }
    }
    fn send(
        &mut self,
        expected: CardProtocol,
        command: &[u8],
        response: &mut [u8],
    ) -> Result<usize, R> {
        let result = (|| {
            if self.protocol != expected {
                return Err(R::State);
            }
            self.remaining = self.remaining.checked_sub(1).ok_or(R::Budget)?;
            let header = command.get(..4).ok_or(R::Structure)?;
            if !matches!(header[0], 0 | 0x10 | 0x0c | 0x1c) {
                return Err(R::Structure);
            }
            let permitted = match self.protocol {
                CardProtocol::Bac => matches!(header[1], 0x84 | 0x82),
                CardProtocol::Pace => matches!(header[1], 0x22 | 0x86),
                CardProtocol::ChipAuthentication => matches!(header[1], 0x22 | 0x86 | 0xb0),
                CardProtocol::TerminalAuthentication => {
                    matches!(header[1], 0x22 | 0x2a | 0x84 | 0x82)
                }
                CardProtocol::ActiveAuthentication => header[1] == 0x88,
            };
            if !permitted {
                return Err(R::State);
            }
            let maximum = response
                .len()
                .min(self.endpoint.capabilities.response_bytes);
            self.endpoint.raw(
                command,
                response.get_mut(..maximum).ok_or(R::Bounds)?,
                CardStage::Protocol,
                self.control,
            )
        })();
        if let Err(reason) = result {
            self.endpoint.fail(reason);
        }
        result
    }
}
fn cancelled(reason: R) -> bool {
    matches!(
        reason,
        R::Interrupted(CardInterruption::Cancelled)
            | R::Transport(CardTransportErrorReason::Cancelled)
    )
}
macro_rules! link {
    ($trait:ident,$reason:ident,$protocol:ident) => {
        impl<T: CardTransport> $trait for ProtocolLink<'_, T> {
            fn transmit(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, $reason> {
                self.send(CardProtocol::$protocol, command, response)
                    .map_err(|r| {
                        if cancelled(r) {
                            $reason::Cancelled
                        } else if r == R::Transport(CardTransportErrorReason::Disconnected) {
                            $reason::Disconnected
                        } else {
                            $reason::Io
                        }
                    })
            }
        }
    };
}
link!(BacTransport, BacTransportErrorReason, Bac);
link!(PaceTransport, PaceTransportErrorReason, Pace);
link!(CaTransport, CaTransportErrorReason, ChipAuthentication);
link!(AaTransport, AaTransportErrorReason, ActiveAuthentication);
impl<T: CardTransport> TaTransport for ProtocolLink<'_, T> {
    fn transmit(
        &mut self,
        command: &[u8],
        response: &mut [u8],
    ) -> Result<usize, TaTransportErrorReason> {
        self.send(CardProtocol::TerminalAuthentication, command, response)
            .map_err(|r| {
                if cancelled(r) {
                    TaTransportErrorReason::Cancelled
                } else {
                    TaTransportErrorReason::Delivery
                }
            })
    }
}
