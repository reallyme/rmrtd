// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#![no_main]
use libfuzzer_sys::fuzz_target;
use rmrtd_core::{
    BacKey, SecureMessagingKeys, SecureMessagingPolicy, SecureMessagingSession,
    SecureMessagingSuite,
    chip_authentication::{
        CaCommandMode, CaKey, CaPolicy, CaSelection, CaTransport, CaTransportErrorReason,
        CaWireMode,
    },
    terminal_authentication::{
        CvcCertificateView, CvcDate, CvcReferenceView, CvcTrustAnchor, CvcaFileView,
        TaChipIdentifier, TaClock, TaClockErrorReason, TaCryptoProvider, TaPolicy, TaRequest,
        TaSigner, TaSignerErrorReason, TaSigningRequest, TaTransport, TaTransportErrorReason,
        TaWireMode, ValidatedTaChain,
    },
};
use rmrtd_crypto::random::{CryptoError, RngOutputKind, SecureRandom};
const ROOT: &[u8] = include_bytes!("../../../vectors/terminal_authentication/cvc_ec_root.der");
const DV: &[u8] = include_bytes!("../../../vectors/terminal_authentication/cvc_ec_dv.der");
const IS: &[u8] = include_bytes!("../../../vectors/terminal_authentication/cvc_ec_is.der");
struct Input<'a>(&'a [u8]);
impl Input<'_> {
    fn response(&mut self, out: &mut [u8]) -> Result<usize, TaTransportErrorReason> {
        let prefix = self.0.get(..2).ok_or(TaTransportErrorReason::Delivery)?;
        let count = usize::from(u16::from_be_bytes([prefix[0], prefix[1]]));
        if count == usize::from(u16::MAX) {
            return Ok(usize::MAX);
        }
        let end = 2usize
            .checked_add(count)
            .ok_or(TaTransportErrorReason::Delivery)?;
        let raw = self.0.get(2..end).ok_or(TaTransportErrorReason::Delivery)?;
        out.get_mut(..count)
            .ok_or(TaTransportErrorReason::Delivery)?
            .copy_from_slice(raw);
        self.0 = self.0.get(end..).ok_or(TaTransportErrorReason::Delivery)?;
        Ok(count)
    }
}
impl TaTransport for Input<'_> {
    fn transmit(
        &mut self,
        _command: &[u8],
        out: &mut [u8],
    ) -> Result<usize, TaTransportErrorReason> {
        self.response(out)
    }
}
impl CaTransport for Input<'_> {
    fn transmit(
        &mut self,
        _command: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CaTransportErrorReason> {
        self.response(out).map_err(|_| CaTransportErrorReason::Io)
    }
}
struct Random;
impl SecureRandom for Random {
    fn fill_secure(&mut self, out: &mut [u8], _kind: RngOutputKind) -> Result<(), CryptoError> {
        out.fill(0);
        let last = out
            .last_mut()
            .ok_or(CryptoError::PROVIDER_RANDOMNESS_UNAVAILABLE)?;
        *last = 2;
        Ok(())
    }
}
struct Clock;
impl TaClock for Clock {
    fn today(&mut self) -> Result<CvcDate, TaClockErrorReason> {
        CvcDate::from_ymd(2026, 1, 1).map_err(|_| TaClockErrorReason::Unavailable)
    }
}
struct Signer;
impl TaSigner for Signer {
    fn sign(
        &mut self,
        request: &TaSigningRequest<'_>,
        out: &mut [u8],
    ) -> Result<usize, TaSignerErrorReason> {
        let signature = include_bytes!("../../../vectors/terminal_authentication/ta_signature.bin");
        if request.expose_message()
            != include_bytes!("../../../vectors/terminal_authentication/ta_message.bin")
        {
            return Err(TaSignerErrorReason::Denied);
        }
        out.get_mut(..signature.len())
            .ok_or(TaSignerErrorReason::Failed)?
            .copy_from_slice(signature);
        Ok(signature.len())
    }
}
fn state_probe(raw: &[u8]) -> Result<(), rmrtd_core::terminal_authentication::TaErrorReason> {
    use rmrtd_core::terminal_authentication::TaErrorReason as R;
    let anchor = CvcTrustAnchor::from_trusted_certificate(
        ROOT,
        TaPolicy::ModernEac,
        TaCryptoProvider::Portable,
    )?;
    let today = CvcDate::from_ymd(2026, 1, 1)?;
    let chain = ValidatedTaChain::validate(
        &anchor,
        &[DV, IS],
        today,
        TaPolicy::ModernEac,
        TaCryptoProvider::Portable,
    )?;
    let bac = BacKey::new("L898902C<", "740812", "120415").map_err(|_| R::Binding)?;
    let id = TaChipIdentifier::from_bac_key(&bac)?;
    let request = TaRequest::new(chain, id, TaWireMode::Extended)?;
    let oid = [4, 0, 127, 0, 7, 2, 2, 3, 2, 2];
    let selection = CaSelection::new(&oid, Some(7), CaCommandMode::At, CaPolicy::ModernOnly)
        .map_err(|_| R::Binding)?;
    let keys = SecureMessagingKeys::new(
        SecureMessagingSuite::Aes128,
        &[0x10; 16],
        &[0x20; 16],
        &[0; 16],
        SecureMessagingPolicy::ModernOnly,
    )?;
    let key = CaKey::parse(
        include_bytes!("../../../vectors/chip_authentication/dg14_ec.der"),
        selection,
    )
    .map_err(|_| R::Binding)?;
    let agreement = key.start(&mut Random).map_err(|_| R::Binding)?;
    let mut ca = Input(include_bytes!(
        "../../../vectors/terminal_authentication/ca_responses.bin"
    ));
    let session = agreement
        .establish(
            &mut ca,
            SecureMessagingSession::new(keys),
            CaWireMode::Extended,
        )
        .map_err(|_| R::Binding)?;
    let confirmed = session.confirm(&mut ca).map_err(|_| R::Binding)?;
    request
        .authenticate(confirmed, &mut Input(raw), &mut Signer, &mut Clock)
        .map(|_| ())
        .map_err(|error| error.reason)
}
fuzz_target!(|raw: &[u8]| {
    if raw.len() > 8193 {
        return;
    }
    let _ = CvcCertificateView::parse(raw);
    let _ = CvcReferenceView::parse(raw);
    let _ = CvcDate::parse(raw);
    let _ = CvcaFileView::parse(raw);
    if raw.first().is_some_and(|b| *b < 2) && raw.len() < 4098 {
        let (Ok(anchor), Ok(today), Some(rest)) = (
            CvcTrustAnchor::from_trusted_certificate(
                ROOT,
                TaPolicy::ModernEac,
                TaCryptoProvider::Portable,
            ),
            CvcDate::from_ymd(2026, 1, 1),
            raw.get(1..),
        ) else {
            return;
        };
        if raw.first() == Some(&0) {
            let _ = ValidatedTaChain::validate(
                &anchor,
                &[DV, rest],
                today,
                TaPolicy::ModernEac,
                TaCryptoProvider::Portable,
            );
        } else {
            let result = state_probe(rest);
            // This public positive seed must reach completed TA. A broken setup
            // must fail the harness instead of silently eliminating state coverage.
            if rest == include_bytes!("../../../vectors/terminal_authentication/ta_responses.bin") {
                assert!(result.is_ok());
            }
        }
    }
});
