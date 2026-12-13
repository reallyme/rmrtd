// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::bridge::{CardProtocol, ProtocolLink};
use super::transport::Endpoint;
use super::{
    CardCapabilities, CardChannel, CardCommand, CardControl, CardError, CardErrorReason as R,
    CardResponse, CardScope, CardStage, CardTransport, FileState,
};
use crate::active_authentication::{AaKey, AaNonce, AaResponse, collect_active_authentication};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardConnectionState {
    Ready,
    Closed,
}
/// Redacted local state, never a passport, issuer, freshness or holder claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CardSnapshot {
    pub state: CardConnectionState,
    pub scope: Option<CardScope>,
    pub protected: bool,
}
/// Owns one physical activation and its sole channel/cache. Dropping any owner
/// attempts physical close; failures never leave reusable local session state.
///
/// ```compile_fail
/// use rmrtd_core::card_io::{CardConnection,CardTransport};
/// fn duplicate<T:CardTransport>(connection:CardConnection<T>) { let _=connection.clone(); }
/// ```
pub struct CardConnection<T: CardTransport> {
    // Field destruction clears keys/evidence before physical close can block.
    pub(super) owner: Option<CardChannel>,
    pub(super) file: Option<FileState>,
    pub(super) scope: Option<CardScope>,
    pub(super) endpoint: Endpoint<T>,
}
impl<T: CardTransport> CardConnection<T> {
    pub fn open(
        transport: T,
        capabilities: CardCapabilities,
        control: &mut dyn CardControl,
    ) -> Result<Self, CardError> {
        Ok(Self {
            endpoint: Endpoint::open(transport, capabilities, control)
                .map_err(|r| CardStage::Open.failure(r))?,
            owner: None,
            scope: None,
            file: None,
        })
    }
    pub fn snapshot(&self) -> CardSnapshot {
        CardSnapshot {
            state: if self.endpoint.ready {
                CardConnectionState::Ready
            } else {
                CardConnectionState::Closed
            },
            scope: self.scope,
            protected: self.owner.is_some(),
        }
    }
    pub fn channel_owner(&self) -> Result<Option<&CardChannel>, R> {
        self.require_ready()?;
        Ok(self.owner.as_ref())
    }
    pub fn close(mut self, control: &mut dyn CardControl) -> Result<(), CardError> {
        self.owner = None;
        self.file = None;
        self.scope = None;
        let result = self
            .endpoint
            .close()
            .map_err(|r| CardStage::Close.failure(r));
        control.observe(super::CardEvent {
            stage: CardStage::Close,
            protected: false,
            outcome: if result.is_ok() {
                super::CardOutcome::Closed
            } else {
                super::CardOutcome::Failed
            },
        });
        result
    }
    pub fn exchange(
        &mut self,
        command: &CardCommand<'_>,
        control: &mut dyn CardControl,
    ) -> Result<CardResponse, CardError> {
        // Raw commands can change card selection; discard all inferred file context.
        self.file = None;
        self.scope = None;
        self.run(command, CardStage::Exchange, control)
    }
    pub(super) fn run(
        &mut self,
        command: &CardCommand<'_>,
        stage: CardStage,
        control: &mut dyn CardControl,
    ) -> Result<CardResponse, CardError> {
        self.require_ready().map_err(|r| stage.failure(r))?;
        let budget = self
            .endpoint
            .start_operation()
            .map_err(|r| stage.failure(r))?;
        let mut channel = self.owner.as_mut().map(CardChannel::channel);
        let result =
            super::exchange::exchange(&mut self.endpoint, &mut channel, command, stage, control)
                .map_err(|r| stage.failure(r));
        self.endpoint.end_operation(budget);
        if result.is_err() {
            self.invalidate();
        }
        result
    }
    pub fn collect_active_authentication(
        &mut self,
        key: &AaKey,
        nonce: &AaNonce,
        control: &mut dyn CardControl,
    ) -> Result<AaResponse, CardError> {
        self.require_ready()
            .map_err(|r| CardStage::Protocol.failure(r))?;
        if self.scope != Some(CardScope::Emrtd) {
            return Err(CardStage::Protocol.failure(R::State));
        }
        let mut transport = ProtocolLink::new(
            &mut self.endpoint,
            CardProtocol::ActiveAuthentication,
            control,
        );
        let channel = self.owner.as_mut().map(CardChannel::channel);
        let result = collect_active_authentication(key, nonce, channel, &mut transport)
            .map_err(|r| CardStage::Protocol.failure(R::ActiveAuthentication(r)));
        if result.is_err() {
            self.invalidate();
        }
        result
    }
    pub(super) fn require_ready(&self) -> Result<(), R> {
        if self.endpoint.ready {
            Ok(())
        } else {
            Err(R::Closed)
        }
    }
    pub(super) fn invalidate(&mut self) {
        self.owner = None;
        self.file = None;
        self.scope = None;
        self.endpoint.stop();
    }
}
impl<T: CardTransport> zeroize::ZeroizeOnDrop for CardConnection<T> {}
impl<T: CardTransport> std::fmt::Debug for CardConnection<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CardConnection([REDACTED])")
    }
}
