// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{TestErrorReason, bytes, case, parse, response};
use rmrtd_core::active_authentication::{
    AaErrorReason as R, AaNonceRegistry, AaSessionBinding, AaStoreErrorReason, AuthenticatedAaKey,
    PendingAaChallenge,
};
use rmrtd_core::sod::signed_data::{
    CmsPolicy, CmsRevocationPolicy, HostCmsCrypto, HostCmsTrust, RevocationUnavailable, SignedData,
};
use rmrtd_crypto::active_authentication::HostAaCrypto;
use rmrtd_crypto::random::{CryptoError, RngOutputKind, SecureRandom};
use std::collections::BTreeSet;
const AT: i64 = 1783036800;
struct Registry {
    seen: BTreeSet<[u8; 8]>,
    deny: bool,
}
impl Registry {
    fn new() -> Self {
        Self {
            seen: BTreeSet::new(),
            deny: false,
        }
    }
}
impl AaNonceRegistry for Registry {
    fn reserve(&mut self, nonce: &[u8; 8]) -> Result<bool, AaStoreErrorReason> {
        if self.deny {
            return Err(AaStoreErrorReason::Unavailable);
        }
        Ok(self.seen.insert(*nonce))
    }
}
struct Random {
    nonce: Vec<u8>,
    fail: bool,
    calls: usize,
}
impl Random {
    fn new(nonce: Vec<u8>) -> Self {
        Self {
            nonce,
            fail: false,
            calls: 0,
        }
    }
}
impl SecureRandom for Random {
    fn fill_secure(
        &mut self,
        output: &mut [u8],
        _purpose: RngOutputKind,
    ) -> Result<(), CryptoError> {
        self.calls += 1;
        output.fill(0xa5);
        if self.fail || output.len() != self.nonce.len() {
            return Err(CryptoError::PROVIDER_RANDOMNESS_UNAVAILABLE);
        }
        output.copy_from_slice(&self.nonce);
        Ok(())
    }
}
fn authenticated(ec: bool) -> Result<AuthenticatedAaKey, TestErrorReason> {
    let row = case(if ec {
        "ec_prime256v1_sha256_named"
    } else {
        "rsa_2048_sha256_b4"
    })?;
    let root = include_bytes!("../../../../vectors/active_authentication/csca.der");
    let raw: &[u8] = if ec {
        include_bytes!("../../../../vectors/active_authentication/sod_ec.der")
    } else {
        include_bytes!("../../../../vectors/active_authentication/sod_rsa.der")
    };
    let owner = SignedData::parse_sod(raw)?;
    let anchors = [root.as_slice()];
    let trust = HostCmsTrust::new(&anchors, &RevocationUnavailable)?;
    let sod = owner.view()?.authenticate(
        &HostCmsCrypto,
        &trust,
        CmsPolicy::default(),
        CmsRevocationPolicy::AllowUnknown,
        AT,
    )?;
    Ok(parse(&row, &HostAaCrypto)?.authenticate(&sod)?)
}
#[test]
fn real_sod_and_fresh_server_challenge_authenticate_rsa_and_ec() -> Result<(), TestErrorReason> {
    for ec in [false, true] {
        let key = authenticated(ec)?;
        let session = AaSessionBinding::new(&[0x51; 32])?;
        let row = case(if ec {
            "ec_prime256v1_sha256_named"
        } else {
            "rsa_2048_sha256_b4"
        })?;
        let mut registry = Registry::new();
        let mut rng = Random::new(bytes(&row.nonce)?);
        let pending = PendingAaChallenge::issue(&key, &session, AT, 120, &mut rng, &mut registry)?;
        assert_eq!(pending.nonce().bytes(), bytes(&row.nonce)?);
        assert_eq!(pending.expires_at(), AT + 120);
        let verified =
            pending.verify(&key, &session, &response(&row)?, &HostAaCrypto, || AT + 1)?;
        assert_eq!(verified.verified_at(), AT + 1);
        assert_eq!(verified.document_binding(), key.document_binding());
        assert_eq!(verified.session_binding(), [0x51; 32]);
        assert_eq!(
            PendingAaChallenge::issue(&key, &session, AT, 120, &mut rng, &mut registry).err(),
            Some(R::Random)
        );
        assert_eq!(rng.calls, 17);
    }
    Ok(())
}
#[test]
fn expiry_clock_rollback_session_document_and_nonce_mismatch_fail() -> Result<(), TestErrorReason> {
    let key = authenticated(false)?;
    let other = authenticated(true)?;
    let session = AaSessionBinding::new(&[1; 32])?;
    let wrong_session = AaSessionBinding::new(&[2; 32])?;
    let row = case("rsa_2048_sha256_b4")?;
    for (before, after, expected) in [
        (AT - 1, AT, Some(R::Time)),
        (AT + 120, AT + 120, Some(R::Expired)),
        (AT, AT + 120, Some(R::Expired)),
        (AT + 2, AT + 1, Some(R::Time)),
    ] {
        let pending = PendingAaChallenge::issue(
            &key,
            &session,
            AT,
            120,
            &mut Random::new(bytes(&row.nonce)?),
            &mut Registry::new(),
        )?;
        let mut times = [before, after].into_iter();
        assert_eq!(
            pending
                .verify(&key, &session, &response(&row)?, &HostAaCrypto, || times
                    .next()
                    .unwrap_or(after))
                .err(),
            expected
        );
    }
    for (verify_key, verify_session) in [(&key, &wrong_session), (&other, &session)] {
        let pending = PendingAaChallenge::issue(
            &key,
            &session,
            AT,
            120,
            &mut Random::new(bytes(&row.nonce)?),
            &mut Registry::new(),
        )?;
        assert_eq!(
            pending
                .verify(
                    verify_key,
                    verify_session,
                    &response(&row)?,
                    &HostAaCrypto,
                    || AT
                )
                .err(),
            Some(R::Binding)
        );
    }
    let pending = PendingAaChallenge::issue(
        &key,
        &session,
        AT,
        120,
        &mut Random::new(vec![1; 8]),
        &mut Registry::new(),
    )?;
    assert_eq!(
        pending
            .verify(&key, &session, &response(&row)?, &HostAaCrypto, || AT)
            .err(),
        Some(R::Challenge)
    );
    Ok(())
}
#[test]
fn issuance_errors_and_atomic_nonce_reservation_are_explicit() -> Result<(), TestErrorReason> {
    let key = authenticated(false)?;
    let session = AaSessionBinding::new(&[1; 32])?;
    for (now, ttl) in [(AT, 0), (AT, -1), (AT, 301), (-1, 120), (i64::MAX, 120)] {
        assert_eq!(
            PendingAaChallenge::issue(
                &key,
                &session,
                now,
                ttl,
                &mut Random::new(vec![1; 8]),
                &mut Registry::new()
            )
            .err(),
            Some(R::Time)
        );
    }
    let mut rng = Random::new(vec![1; 8]);
    rng.fail = true;
    assert_eq!(
        PendingAaChallenge::issue(&key, &session, AT, 120, &mut rng, &mut Registry::new()).err(),
        Some(R::Random)
    );
    let mut registry = Registry::new();
    registry.deny = true;
    assert_eq!(
        PendingAaChallenge::issue(
            &key,
            &session,
            AT,
            120,
            &mut Random::new(vec![1; 8]),
            &mut registry
        )
        .err(),
        Some(R::Store(AaStoreErrorReason::Unavailable))
    );
    Ok(())
}
#[test]
fn wrong_exact_dg15_and_dg14_hashes_cannot_acquire_issuer_authority() -> Result<(), TestErrorReason>
{
    let owner = SignedData::parse_sod(include_bytes!(
        "../../../../vectors/active_authentication/sod_rsa.der"
    ))?;
    let anchors = [include_bytes!("../../../../vectors/active_authentication/csca.der").as_slice()];
    let trust = HostCmsTrust::new(&anchors, &RevocationUnavailable)?;
    let sod = owner.view()?.authenticate(
        &HostCmsCrypto,
        &trust,
        CmsPolicy::default(),
        CmsRevocationPolicy::AllowUnknown,
        AT,
    )?;
    assert_eq!(
        parse(&case("rsa_3072_sha256_b4")?, &HostAaCrypto)?
            .authenticate(&sod)
            .err(),
        Some(R::Issuer)
    );
    let ec_owner = SignedData::parse_sod(include_bytes!(
        "../../../../vectors/active_authentication/sod_ec.der"
    ))?;
    let ec_sod = ec_owner.view()?.authenticate(
        &HostCmsCrypto,
        &trust,
        CmsPolicy::default(),
        CmsRevocationPolicy::AllowUnknown,
        AT,
    )?;
    let selected = case("ec_prime256v1_sha256_named")?;
    let mut changed = bytes(selected.dg14.as_deref().ok_or(TestErrorReason::Fixture)?)?;
    *changed.last_mut().ok_or(TestErrorReason::Fixture)? = 2;
    let key = super::AaKey::parse(
        &bytes(&selected.dg15)?,
        Some(&changed),
        super::AaPolicy::ModernOnly,
        &HostAaCrypto,
    )?;
    assert_eq!(key.authenticate(&ec_sod).err(), Some(R::Issuer));
    let ec = parse(&case("ec_prime256v1_sha256_named")?, &HostAaCrypto)?;
    assert_eq!(ec.authenticate(&sod).err(), Some(R::Issuer));
    Ok(())
}
