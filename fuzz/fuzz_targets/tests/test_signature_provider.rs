// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#![no_main]
use libfuzzer_sys::fuzz_target;
use rmrtd_crypto::primitives::{
    DigestAlgorithm as D, PublicKeyInfoView, SignatureScheme as S, SignatureVerifier,
    SoftwareSignatureVerifier as V, VerificationPolicy,
};
use zeroize::Zeroizing;
const MAX_INPUT: usize = 8193;
const PUBLIC: &[u8] = include_bytes!("../../../vectors/signature_provider/positive_spki.der");
const SIGNATURE: &[u8] =
    include_bytes!("../../../vectors/signature_provider/positive_signature.der");
const MESSAGE: &[u8] = include_bytes!("../../../vectors/signature_provider/message.bin");
fn positive() -> bool {
    matches!(
        PublicKeyInfoView::parse(PUBLIC).and_then(|k| V.verify(
            &k,
            S::Ecdsa(D::Sha256),
            MESSAGE,
            SIGNATURE,
            VerificationPolicy::default()
        )),
        Ok(())
    )
}
fuzz_target!(|input: &[u8]| {
    if input.len() > MAX_INPUT {
        return;
    }
    static POSITIVE: std::sync::Once = std::sync::Once::new();
    POSITIVE.call_once(|| assert!(positive()));
    let Some(mode) = input.first() else {
        return;
    };
    let raw = input.get(1..).unwrap_or(&[]);
    if mode % 3 == 0 {
        if let Ok(key) = PublicKeyInfoView::parse(raw) {
            let _ = V.verify(
                &key,
                S::Ecdsa(D::Sha256),
                MESSAGE,
                SIGNATURE,
                VerificationPolicy::default(),
            );
        }
    } else if let Ok(key) = PublicKeyInfoView::parse(PUBLIC) {
        if mode % 3 == 1 {
            let _ = V.verify(
                &key,
                S::Ecdsa(D::Sha256),
                MESSAGE,
                raw,
                VerificationPolicy::default(),
            );
        } else {
            let _ = V.verify(
                &key,
                S::Ecdsa(D::Sha256),
                raw,
                SIGNATURE,
                VerificationPolicy::default(),
            );
        }
    }
    let mut public = Zeroizing::new(PUBLIC.to_vec());
    let at = usize::from(*mode) % public.len();
    let Some(left) = public.len().checked_sub(at) else {
        return;
    };
    let n = raw.len().min(left);
    if let (Some(dest), Some(source)) = (
        at.checked_add(n).and_then(|end| public.get_mut(at..end)),
        raw.get(..n),
    ) {
        dest.copy_from_slice(source);
        let _ = PublicKeyInfoView::parse(&public).and_then(|key| {
            V.verify(
                &key,
                S::Ecdsa(D::Sha512),
                MESSAGE,
                SIGNATURE,
                VerificationPolicy::default(),
            )
        });
    }
});
