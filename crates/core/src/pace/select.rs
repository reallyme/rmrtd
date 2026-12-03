// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    PaceCommand, PaceError, PaceErrorReason as Reason, PaceNonce, PaceParameterReference,
    PaceStage, PaceStaticKey, wire,
};

/// Consuming protocol entry. Password derivation and policy selection precede
/// all I/O, so disabled profiles cannot send a password reference to a card.
///
/// ```compile_fail
/// use rmrtd_core::pace::PaceStart;
/// fn replay(start: PaceStart, response: &[u8]) {
///     let _ = start.accept(response);
///     let _ = start.accept(response);
/// }
/// ```
pub struct PaceStart {
    key: PaceStaticKey,
    parameter: PaceParameterReference,
}
impl PaceStart {
    pub fn new(key: PaceStaticKey, parameter: PaceParameterReference) -> Self {
        Self { key, parameter }
    }
    pub fn command(&self) -> Result<PaceCommand, PaceError> {
        PaceCommand::select(self.key.suite(), self.key.key_reference(), self.parameter)
            .map_err(|reason| PaceStage::Select.failure(reason))
    }
    pub fn accept(self, response: &[u8]) -> Result<PaceNonce, PaceError> {
        let data =
            wire::response_data(response).map_err(|reason| PaceStage::Select.failure(reason))?;
        // ICAO 9303-11 4.4.4.2: successful MSE:Set AT has no response data.
        if !data.is_empty() {
            return Err(PaceStage::Select.failure(Reason::Structure));
        }
        Ok(PaceNonce { key: self.key })
    }
}
impl zeroize::ZeroizeOnDrop for PaceStart {}
