// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    CommandApduView, ExpectedLength, SecureMessagingKeys, SecureMessagingResponse,
    SecureMessagingSuite, WrappedCommand, command, error::SecureMessagingErrorReason as Reason,
    response,
};

#[derive(Clone, Copy)]
enum State {
    Ready,
    Response {
        ins: u8,
        expected: Option<ExpectedLength>,
    },
    Failed,
}
/// A single channel. It cannot be cloned or serialized because keys and counters
/// must not fork. Ambiguous transport outcomes require explicit `terminate`.
///
/// ```compile_fail
/// use rmrtd_core::SecureMessagingSession;
/// fn fork(session: SecureMessagingSession) { let _ = session.clone(); }
/// ```
pub struct SecureMessagingSession {
    keys: Option<SecureMessagingKeys>,
    state: State,
}
impl SecureMessagingSession {
    pub fn new(keys: SecureMessagingKeys) -> Self {
        Self {
            keys: Some(keys),
            state: State::Ready,
        }
    }
    pub fn suite(&self) -> Result<SecureMessagingSuite, Reason> {
        Ok(self.material()?.suite)
    }
    pub fn expose_counter(&self) -> Result<&[u8], Reason> {
        Ok(self.material()?.counter_bytes())
    }
    pub fn is_defunct(&self) -> bool {
        matches!(self.state, State::Failed)
    }
    pub fn wrap_apdu(&mut self, raw: &[u8]) -> Result<WrappedCommand, Reason> {
        if self.is_defunct() {
            return Err(Reason::SessionDefunct);
        }
        let result = CommandApduView::parse(raw).and_then(|view| self.wrap_command(view));
        if result.is_err() {
            self.terminate();
        }
        result
    }
    pub fn wrap_command(&mut self, command: CommandApduView<'_>) -> Result<WrappedCommand, Reason> {
        let result = self.wrap_inner(command);
        if result.is_err() {
            self.terminate();
        }
        result
    }
    fn wrap_inner(&mut self, view: CommandApduView<'_>) -> Result<WrappedCommand, Reason> {
        self.require_ready()?;
        let keys = self.keys.as_mut().ok_or(Reason::SessionDefunct)?;
        keys.increment()?;
        let encoded = command::wrap(keys, &view)?;
        self.state = State::Response {
            ins: view.header()[1],
            expected: view.expected_length(),
        };
        Ok(encoded)
    }
    pub fn unwrap_response(&mut self, raw: &[u8]) -> Result<SecureMessagingResponse, Reason> {
        let result = self.unwrap_inner(raw);
        if result.is_err() {
            self.terminate();
        }
        result
    }
    fn unwrap_inner(&mut self, raw: &[u8]) -> Result<SecureMessagingResponse, Reason> {
        let (ins, expected) = match self.state {
            State::Response { ins, expected } => (ins, expected),
            State::Ready => return Err(Reason::Sequence),
            State::Failed => return Err(Reason::SessionDefunct),
        };
        let keys = self.keys.as_mut().ok_or(Reason::SessionDefunct)?;
        keys.increment()?;
        // A uniform authenticated-response error prevents padding/provider
        // diagnostics from becoming a decryption oracle at the protocol boundary.
        let output = response::unwrap(keys, raw, ins, expected)
            .map_err(|_| Reason::ResponseAuthentication)?;
        self.state = State::Ready;
        Ok(output)
    }
    /// Install fresh agreement keys only after the last response used the old
    /// keys/SSC (ICAO 9303-11 9.8.2). This does not authenticate an agreement.
    pub fn restart(&mut self, fresh: SecureMessagingKeys) -> Result<(), Reason> {
        if let Err(error) = self.require_ready() {
            self.terminate();
            return Err(error);
        }
        let previous = self.material()?;
        // Local hardening: a restart must change both keys so a reset SSC
        // cannot reuse encryption IVs or authentication inputs under an old key.
        let reused = rmrtd_crypto::ct_eq(
            previous.encryption.expose_secret(),
            fresh.encryption.expose_secret(),
        ) | rmrtd_crypto::ct_eq(
            previous.authentication.expose_secret(),
            fresh.authentication.expose_secret(),
        );
        if reused {
            self.terminate();
            return Err(Reason::KeyReuse);
        }
        self.keys = Some(fresh);
        Ok(())
    }
    pub fn terminate(&mut self) {
        self.keys = None;
        self.state = State::Failed;
    }
    fn material(&self) -> Result<&SecureMessagingKeys, Reason> {
        self.keys.as_ref().ok_or(Reason::SessionDefunct)
    }
    fn require_ready(&self) -> Result<(), Reason> {
        match self.state {
            State::Ready => Ok(()),
            State::Response { .. } => Err(Reason::Sequence),
            State::Failed => Err(Reason::SessionDefunct),
        }
    }
}
impl zeroize::ZeroizeOnDrop for SecureMessagingSession {}
impl std::fmt::Debug for SecureMessagingSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecureMessagingSession([REDACTED])")
    }
}
