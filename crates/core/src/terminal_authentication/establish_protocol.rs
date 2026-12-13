// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::key::concat;
use super::{
    CvcDate, CvcRights, TaAlgorithm, TaChipIdentifier, TaClockErrorReason, TaCommand, TaError,
    TaErrorReason as R, TaSignerErrorReason, TaStage, TaTransportErrorReason, TaWireMode,
    ValidatedTaChain, wire,
};
use crate::{
    chip_authentication::ConfirmedCaSession,
    security::secure_messaging::{SecureMessagingResponse, SecureMessagingSession},
};
use rmrtd_crypto::primitives::{DigestAlgorithm, SecretBytes, digest_parts};
use zeroize::Zeroizing;
const MAX_RESPONSE_BYTES: usize = 512;
pub trait TaTransport {
    /// Borrows are transient: adapters must not retain or log APDU buffers.
    fn transmit(
        &mut self,
        command: &[u8],
        response: &mut [u8],
    ) -> Result<usize, TaTransportErrorReason>;
}
pub trait TaClock {
    fn today(&mut self) -> Result<CvcDate, TaClockErrorReason>;
}
/// A request can only be created while executing the CA-bound TA state machine.
pub struct TaSigningRequest<'a> {
    algorithm: TaAlgorithm,
    holder: &'a [u8],
    message: &'a [u8],
}
impl TaSigningRequest<'_> {
    pub fn algorithm(&self) -> TaAlgorithm {
        self.algorithm
    }
    /// The signing certificate's Certificate Holder Reference, not a reference
    /// to the travel document holder or credential subject.
    pub fn holder_reference(&self) -> &[u8] {
        self.holder
    }
    pub fn expose_message(&self) -> &[u8] {
        self.message
    }
}
pub trait TaSigner {
    /// Use protected key storage/HSMs. Return a modulus-width RSA signature or
    /// fixed-width r||s ECDSA. Do not retain/log the chip identifier or challenge.
    fn sign(
        &mut self,
        request: &TaSigningRequest<'_>,
        output: &mut [u8],
    ) -> Result<usize, TaSignerErrorReason>;
}
/// One consuming authorization attempt.
///
/// ```compile_fail
/// use rmrtd_core::terminal_authentication::TaRequest;
/// fn duplicate(request: TaRequest<'_>) { let _ = request.clone(); }
/// ```
pub struct TaRequest<'a> {
    chain: ValidatedTaChain<'a>,
    identifier: TaChipIdentifier,
    wire: TaWireMode,
}
impl zeroize::ZeroizeOnDrop for TaRequest<'_> {}
impl<'a> TaRequest<'a> {
    pub fn new(
        chain: ValidatedTaChain<'a>,
        identifier: TaChipIdentifier,
        wire: TaWireMode,
    ) -> Result<Self, R> {
        wire::plan(&chain, wire)?;
        Ok(Self {
            chain,
            identifier,
            wire,
        })
    }
    /// Reviewable certificate/selection commands. This plan contains no challenge
    /// response and grants no authentication authority.
    pub fn planned_commands(&self) -> Result<Vec<TaCommand>, R> {
        wire::plan(&self.chain, self.wire)
    }
    /// Preserve the server's issuer/document/session decision while consuming
    /// the same CA owner. Session authorization remains the server adapter's job.
    pub fn authenticate_verified(
        self,
        ca: crate::chip_authentication::VerifiedCa,
        transport: &mut impl TaTransport,
        signer: &mut impl TaSigner,
        clock: &mut impl TaClock,
    ) -> Result<TaSession, TaError> {
        let binding =
            super::TaIssuerBinding::from_verified(&ca).map_err(|r| TaStage::Prepare.failure(r))?;
        let mut result = self.authenticate(ca.into_ta_confirmed(), transport, signer, clock)?;
        result.issuer = Some(binding);
        Ok(result)
    }
    /// Consumes the newest confirmed CA channel. There is no result import,
    /// channel substitution or second TA attempt on this owner.
    ///
    /// ```compile_fail
    /// use rmrtd_core::terminal_authentication::{TaRequest,TaTransport,TaSigner,TaClock};
    /// use rmrtd_core::security::secure_messaging::SecureMessagingSession;
    /// fn bypass(r: TaRequest<'_>,s: SecureMessagingSession,t: &mut impl TaTransport,k: &mut impl TaSigner,c: &mut impl TaClock) {
    ///     let _=r.authenticate(s,t,k,c);
    /// }
    /// ```
    pub fn authenticate(
        self,
        ca: ConfirmedCaSession,
        transport: &mut impl TaTransport,
        signer: &mut impl TaSigner,
        clock: &mut impl TaClock,
    ) -> Result<TaSession, TaError> {
        let (mut channel, compression) = ca.into_ta_parts();
        let result = self.execute(&mut channel, &compression, transport, signer, clock);
        match result {
            Ok((challenge, binding)) => {
                let holder = SecretBytes::from_slice(
                    self.chain
                        .terminal_reference()
                        .map_err(|r| TaStage::Prepare.failure(r))?,
                )
                .map_err(|r| TaStage::Prepare.failure(r.into()))?;
                Ok(TaSession {
                    channel,
                    rights: self.chain.rights,
                    authority: self.chain.authority,
                    holder,
                    challenge,
                    binding,
                    issuer: None,
                })
            }
            Err(error) => {
                channel.terminate();
                Err(error)
            }
        }
    }
    fn execute(
        &self,
        channel: &mut SecureMessagingSession,
        compression: &SecretBytes,
        transport: &mut impl TaTransport,
        signer: &mut impl TaSigner,
        clock: &mut impl TaClock,
    ) -> Result<(SecretBytes, SecretBytes), TaError> {
        let first = today(clock).map_err(|r| TaStage::Prepare.failure(r))?;
        self.chain
            .check_at(first)
            .map_err(|r| TaStage::Prepare.failure(r))?;
        for command in self
            .planned_commands()
            .map_err(|r| TaStage::Prepare.failure(r))?
        {
            exchange_empty(transport, channel, &command)?;
        }
        let command = wire::challenge().map_err(|r| TaStage::Challenge.failure(r))?;
        let response = exchange(transport, channel, &command)?;
        if response.data().len() != usize::from(super::TA_CHALLENGE_BYTES) {
            return Err(TaStage::Challenge.failure(R::Length));
        }
        let challenge = SecretBytes::from_slice(response.data())
            .map_err(|r| TaStage::Challenge.failure(r.into()))?;
        // ICAO 9303-11 7.1.2: ID_IC || r_IC || Comp(PK_DH,IFD). The
        // compression is taken from this consumed CA channel, never the caller.
        let message = concat(&[
            self.identifier.expose_identifier(),
            challenge.expose_secret(),
            compression.expose_secret(),
        ])
        .map_err(|r| TaStage::Sign.failure(r))?;
        let mut signature = Zeroizing::new([0; super::MAX_TA_SIGNATURE_BYTES]);
        let request = TaSigningRequest {
            algorithm: self.chain.terminal_algorithm(),
            holder: self
                .chain
                .terminal_reference()
                .map_err(|r| TaStage::Sign.failure(r))?,
            message: &message,
        };
        let size = signer
            .sign(&request, &mut signature[..])
            .map_err(|r| TaStage::Sign.failure(R::Signer(r)))?;
        let signature = signature
            .get(..size)
            .ok_or_else(|| TaStage::Sign.failure(R::Length))?;
        self.chain
            .terminal_key
            .verify(self.chain.provider, &message, signature, self.chain.policy)
            .map_err(|r| TaStage::Sign.failure(r))?;
        let signed_at = today(clock).map_err(|r| TaStage::Sign.failure(r))?;
        if signed_at < first {
            return Err(TaStage::Sign.failure(R::Validity));
        }
        self.chain
            .check_at(signed_at)
            .map_err(|r| TaStage::Sign.failure(r))?;
        for command in wire::authenticate(signature, self.wire)
            .map_err(|r| TaStage::Authenticate.failure(r))?
        {
            exchange_empty(transport, channel, &command)?;
        }
        let current = today(clock).map_err(|r| TaStage::Authenticate.failure(r))?;
        // Local monotonic-clock policy applies to every observation, including
        // a date advancing during signing and then rolling back before return.
        if current < signed_at {
            return Err(TaStage::Authenticate.failure(R::Validity));
        }
        self.chain
            .check_at(current)
            .map_err(|r| TaStage::Authenticate.failure(r))?;
        let hash = digest_parts(
            DigestAlgorithm::Sha256,
            &[
                b"rmrtd TA v1",
                &message,
                self.chain
                    .terminal_reference()
                    .map_err(|r| TaStage::Authenticate.failure(r))?,
                &[self.chain.rights.bits()],
            ],
        )
        .map_err(|r| TaStage::Authenticate.failure(r.into()))?;
        Ok((
            challenge,
            SecretBytes::from_slice(&hash).map_err(|r| TaStage::Authenticate.failure(r.into()))?,
        ))
    }
}
/// Chip-accepted authorization belongs to this exact protected channel. It is
/// neither a transferable passport proof nor an assertion about the holder.
///
/// ```compile_fail
/// use rmrtd_core::terminal_authentication::TaSession;
/// fn duplicate(session: TaSession) { let _ = session.clone(); }
/// ```
pub struct TaSession {
    channel: SecureMessagingSession,
    rights: CvcRights,
    authority: SecretBytes,
    holder: SecretBytes,
    challenge: SecretBytes,
    binding: SecretBytes,
    issuer: Option<super::TaIssuerBinding>,
}
impl TaSession {
    pub(crate) fn card_channel(&mut self) -> &mut SecureMessagingSession {
        &mut self.channel
    }
    pub fn issuer_binding(&self) -> Option<&super::TaIssuerBinding> {
        self.issuer.as_ref()
    }
    pub fn effective_rights(&self) -> CvcRights {
        self.rights
    }
    pub fn authority_reference(&self) -> &[u8] {
        self.authority.expose_secret()
    }
    /// The terminal certificate's Certificate Holder Reference, not a reference
    /// to the travel document holder or credential subject.
    pub fn holder_reference(&self) -> &[u8] {
        self.holder.expose_secret()
    }
    pub fn expose_challenge(&self) -> &[u8] {
        self.challenge.expose_secret()
    }
    pub fn transcript_binding(&self) -> &[u8] {
        self.binding.expose_secret()
    }
    pub fn into_channel(self) -> SecureMessagingSession {
        self.channel
    }
}
impl zeroize::ZeroizeOnDrop for TaSession {}
fn today(clock: &mut impl TaClock) -> Result<CvcDate, R> {
    clock.today().map_err(R::Clock)
}
fn exchange_empty(
    transport: &mut impl TaTransport,
    channel: &mut SecureMessagingSession,
    command: &TaCommand,
) -> Result<(), TaError> {
    let response = exchange(transport, channel, command)?;
    if !response.data().is_empty() {
        return Err(command.stage.failure(R::Structure));
    }
    Ok(())
}
fn exchange(
    transport: &mut impl TaTransport,
    channel: &mut SecureMessagingSession,
    command: &TaCommand,
) -> Result<SecureMessagingResponse, TaError> {
    let mut run = || -> Result<SecureMessagingResponse, R> {
        let wrapped = channel.wrap_apdu(command.encoded())?;
        let mut raw = Zeroizing::new([0; MAX_RESPONSE_BYTES]);
        let size = transport
            .transmit(wrapped.encoded(), &mut raw[..])
            .map_err(R::Transport)?;
        if !(2..=MAX_RESPONSE_BYTES).contains(&size) {
            return Err(R::Length);
        }
        let response = channel.unwrap_response(raw.get(..size).ok_or(R::Length)?)?;
        if response.status_word() != 0x9000 {
            return Err(R::Denied(response.status_word()));
        }
        Ok(response)
    };
    run().map_err(|r| command.stage.failure(r))
}
