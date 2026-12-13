// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Permit the ICAO explicit EC encoding while retaining strict path validation.
#![allow(unsafe_code)]

use crate::primitives::{PublicKeyInfoView, UncompressedPointView, ValidatedPublicKeyInfo};
use foreign_types::ForeignTypeRef;
use openssl::x509::{X509Ref, X509StoreContextRef};
use openssl_sys::{
    X509_STORE_CTX, X509_STORE_CTX_get_current_cert, X509_STORE_CTX_get_error,
    X509_STORE_CTX_set_error, X509_V_OK,
};
use std::ffi::c_int;
use std::panic::catch_unwind;
use x509_parser::prelude::parse_x509_certificate;
use zeroize::Zeroizing;

// Stable OpenSSL x509_vfy.h value. The locked bindings omit the error constant
// and the per-context setter. The non-strict mode also reports this error.
const X509_V_ERR_EC_KEY_EXPLICIT_PARAMS: c_int = 94;

unsafe extern "C" {
    fn X509_STORE_CTX_set_verify_cb(
        ctx: *mut X509_STORE_CTX,
        callback: extern "C" fn(c_int, *mut X509_STORE_CTX) -> c_int,
    );
}

pub(super) fn allow_explicit_icao_ec(context: &mut X509StoreContextRef) {
    // SAFETY: The caller owns the initialized context for this synchronous
    // verification. The callback has a static address and retains no pointers.
    unsafe { X509_STORE_CTX_set_verify_cb(context.as_ptr(), verify_callback) };
}

extern "C" fn verify_callback(ok: c_int, context: *mut X509_STORE_CTX) -> c_int {
    if context.is_null() {
        return 0;
    }
    if ok != 0 {
        return ok;
    }
    // SAFETY: OpenSSL invokes this synchronously with the live context. No
    // Rust reference to the context or its contents escapes the callback.
    let certificate = unsafe {
        if X509_STORE_CTX_get_error(context) != X509_V_ERR_EC_KEY_EXPLICIT_PARAMS {
            return 0;
        }
        X509_STORE_CTX_get_current_cert(context)
    };
    if certificate.is_null() {
        return 0;
    }
    let valid = catch_unwind(|| {
        // SAFETY: The context owns this certificate for the duration of the
        // callback. Only an immutable borrow is created and no handle is freed.
        validate_explicit_key(unsafe { X509Ref::from_ptr(certificate) })
    });
    if !matches!(valid, Ok(true)) {
        return 0;
    }
    // SAFETY: The context is still live and OpenSSL delegates this specific
    // error to the callback. Clearing it resumes all remaining path checks.
    unsafe { X509_STORE_CTX_set_error(context, X509_V_OK) };
    1
}

fn validate_explicit_key(certificate: &X509Ref) -> bool {
    let Ok(raw) = certificate.to_der() else {
        return false;
    };
    let raw = Zeroizing::new(raw);
    let Ok((remaining, certificate)) = parse_x509_certificate(&raw) else {
        return false;
    };
    if !remaining.is_empty() {
        return false;
    }
    let spki = certificate.public_key().raw;
    let Ok(view) = PublicKeyInfoView::parse(spki) else {
        return false;
    };
    let Ok(Some(domain)) = view.explicit_ec_parameters() else {
        return false;
    };
    // Doc 9303-12 §4.1.6.3 requires explicit domain parameters including the
    // cofactor, and uncompressed points. Match the domain and its public key
    // against the existing provider's validated group registry.
    domain.cofactor.is_some()
        && UncompressedPointView::parse(view.key_bits(), domain.p).is_ok()
        && ValidatedPublicKeyInfo::parse(spki).is_ok()
}
