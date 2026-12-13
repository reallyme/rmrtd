// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{
    CaErrorReason as R, Random, TestErrorReason, Transport, bytes, case, old, parse, wire_mode,
    wires,
};
use rmrtd_core::chip_authentication::{
    AuthenticatedCaKey, CaEphemeralRegistry, CaSessionBinding, CaStoreErrorReason,
    PendingCaChallenge,
};
use rmrtd_core::sod::signed_data::{
    CmsPolicy, CmsRevocationPolicy, HostCmsCrypto, HostCmsTrust, RevocationUnavailable, SignedData,
};
use std::collections::BTreeSet;
const AT: i64 = 1783036800;
struct Registry {
    seen: BTreeSet<[u8; 32]>,
    failure: bool,
}
impl Registry {
    fn new() -> Self {
        Self {
            seen: BTreeSet::new(),
            failure: false,
        }
    }
}
impl CaEphemeralRegistry for Registry {
    fn reserve(&mut self, value: &[u8; 32]) -> Result<bool, CaStoreErrorReason> {
        if self.failure {
            Err(CaStoreErrorReason::Unavailable)
        } else {
            Ok(self.seen.insert(*value))
        }
    }
}
fn authenticated(domain: u8) -> Result<AuthenticatedCaKey, TestErrorReason> {
    authenticated_with_policy(
        domain,
        rmrtd_core::chip_authentication::CaPolicy::AllowReducedStrength,
    )
}
fn authenticated_with_policy(
    domain: u8,
    policy: rmrtd_core::chip_authentication::CaPolicy,
) -> Result<AuthenticatedCaKey, TestErrorReason> {
    let row = case(if domain == 1 {
        "d1_s1_pkcs3_ordinary"
    } else {
        "d13_s1_named_ordinary"
    })?;
    let raw: &[u8] = if domain == 1 {
        include_bytes!("../../../../vectors/chip_authentication/sod_d1.der")
    } else {
        include_bytes!("../../../../vectors/chip_authentication/sod_d13.der")
    };
    let root = include_bytes!("../../../../vectors/chip_authentication/csca.der");
    let anchors = [root.as_slice()];
    let owner = SignedData::parse_sod(raw)?;
    let trust = HostCmsTrust::new(&anchors, &RevocationUnavailable)?;
    let content = owner.view()?.authenticate(
        &HostCmsCrypto,
        &trust,
        CmsPolicy::default(),
        CmsRevocationPolicy::AllowUnknown,
        AT,
    )?;
    let selection = rmrtd_core::chip_authentication::CaSelection::new(
        &bytes(&row.oid)?,
        Some(row.key_id),
        rmrtd_core::chip_authentication::CaCommandMode::At,
        policy,
    )?;
    Ok(
        rmrtd_core::chip_authentication::CaKey::parse(&bytes(&row.dg14)?, selection)?
            .authenticate(&content)?,
    )
}
#[test]
fn issuer_and_consuming_fresh_server_state_verify_dh_and_ec() -> Result<(), TestErrorReason> {
    for domain in [1, 13] {
        let key = authenticated(domain)?;
        let binding = CaSessionBinding::new(&[0x51; 32])?;
        let wire = wires()?
            .into_iter()
            .find(|w| {
                w.case_id
                    == if domain == 1 {
                        "d1_s1_pkcs3_ordinary"
                    } else {
                        "d13_s1_named_ordinary"
                    }
                    && w.wire == "extended"
            })
            .ok_or(TestErrorReason::Fixture)?;
        let row = case(&wire.case_id)?;
        let mut rng = Random::new(bytes(&row.terminal_scalar)?);
        let mut registry = Registry::new();
        let pending = PendingCaChallenge::issue(&key, &binding, AT, 120, &mut rng, &mut registry)?;
        assert_eq!(pending.public_value(), bytes(&row.terminal_public)?);
        assert_eq!(pending.expires_at(), AT + 120);
        let mut transport = Transport::new(&wire, true)?;
        let verified = pending.verify(
            &key,
            &binding,
            &mut transport,
            old(&wire)?,
            wire_mode(&wire),
            || AT + 1,
        )?;
        assert_eq!(verified.document_binding(), key.document_binding());
        assert_eq!(verified.session_binding(), [0x51; 32]);
        assert_eq!(verified.challenge_fingerprint().len(), 32);
        assert_eq!(verified.verified_at(), AT + 1);
        assert_eq!(verified.suite(), key.key().suite());
        assert_eq!(verified.key_id(), key.key().key_id());
        assert_eq!(verified.compressed_public_key(), bytes(&row.compressed)?);
        assert!(!verified.into_channel().is_defunct());
        assert_eq!(
            PendingCaChallenge::issue(&key, &binding, AT, 120, &mut rng, &mut registry).err(),
            Some(R::Random)
        );
        assert_eq!(rng.calls, 17);
    }
    Ok(())
}
#[test]
fn expiry_rollback_wrong_context_and_document_fail_before_or_after_io()
-> Result<(), TestErrorReason> {
    let key = authenticated(13)?;
    let other_key = authenticated(1)?;
    let binding = CaSessionBinding::new(&[0x51; 32])?;
    let other_binding = CaSessionBinding::new(&[0x52; 32])?;
    let wire = wires()?
        .into_iter()
        .find(|w| w.case_id == "d13_s1_named_ordinary" && w.wire == "extended")
        .ok_or(TestErrorReason::Fixture)?;
    let row = case(&wire.case_id)?;
    for (before, after, reason, calls) in [
        (AT - 1, AT, R::Time, 0),
        (AT + 120, AT + 120, R::Expired, 0),
        (AT, AT + 120, R::Expired, 3),
        (AT + 2, AT + 1, R::Time, 3),
    ] {
        let pending = PendingCaChallenge::issue(
            &key,
            &binding,
            AT,
            120,
            &mut Random::new(bytes(&row.terminal_scalar)?),
            &mut Registry::new(),
        )?;
        let mut transport = Transport::new(&wire, true)?;
        let mut count = 0;
        let err = pending
            .verify(
                &key,
                &binding,
                &mut transport,
                old(&wire)?,
                wire_mode(&wire),
                || {
                    count += 1;
                    if count == 1 { before } else { after }
                },
            )
            .err()
            .ok_or(TestErrorReason::Fixture)?;
        assert_eq!(err.reason(), reason);
        assert_eq!(transport.calls, calls);
    }
    for (selected, context) in [(&other_key, &binding), (&key, &other_binding)] {
        let pending = PendingCaChallenge::issue(
            &key,
            &binding,
            AT,
            120,
            &mut Random::new(bytes(&row.terminal_scalar)?),
            &mut Registry::new(),
        )?;
        let mut transport = Transport::new(&wire, true)?;
        assert_eq!(
            pending
                .verify(
                    selected,
                    context,
                    &mut transport,
                    old(&wire)?,
                    wire_mode(&wire),
                    || AT
                )
                .err()
                .map(|e| e.reason()),
            Some(R::Binding)
        );
        assert_eq!(transport.calls, 0);
    }
    for (now, ttl) in [(-1, 120), (AT, 0), (AT, 301), (i64::MAX, 1)] {
        assert_eq!(
            PendingCaChallenge::issue(
                &key,
                &binding,
                now,
                ttl,
                &mut Random::new(bytes(&row.terminal_scalar)?),
                &mut Registry::new()
            )
            .err(),
            Some(R::Time)
        );
    }
    let mut registry = Registry::new();
    registry.failure = true;
    assert_eq!(
        PendingCaChallenge::issue(
            &key,
            &binding,
            AT,
            120,
            &mut Random::new(bytes(&row.terminal_scalar)?),
            &mut registry
        )
        .err(),
        Some(R::Store(CaStoreErrorReason::Unavailable))
    );
    Ok(())
}
#[test]
fn signed_dg14_hash_is_required_for_selected_key() -> Result<(), TestErrorReason> {
    let root = include_bytes!("../../../../vectors/chip_authentication/csca.der");
    let anchors = [root.as_slice()];
    let owner = SignedData::parse_sod(include_bytes!(
        "../../../../vectors/chip_authentication/sod_d13.der"
    ))?;
    let trust = HostCmsTrust::new(&anchors, &RevocationUnavailable)?;
    let content = owner.view()?.authenticate(
        &HostCmsCrypto,
        &trust,
        CmsPolicy::default(),
        CmsRevocationPolicy::AllowUnknown,
        AT,
    )?;
    let wrong = case("d1_s1_pkcs3_ordinary")?;
    assert_eq!(
        parse(&wrong, rmrtd_core::chip_authentication::CaCommandMode::At)?
            .authenticate(&content)
            .err(),
        Some(R::Issuer)
    );
    Ok(())
}
#[test]
fn opposite_ephemeral_points_cannot_reuse_a_server_challenge_stream() -> Result<(), TestErrorReason>
{
    let cases = super::sign_equivalences()?;
    let key = authenticated(13)?;
    let binding = CaSessionBinding::new(&[0x51; 32])?;
    let row = cases
        .iter()
        .find(|r| r.domain == 13)
        .ok_or(TestErrorReason::Fixture)?;
    let mut registry = Registry::new();
    let original = PendingCaChallenge::issue(
        &key,
        &binding,
        AT,
        120,
        &mut Random::new(bytes(&row.scalar)?),
        &mut registry,
    )?;
    drop(original);
    let mut reflected = Random::new(bytes(&row.negative_scalar)?);
    assert_eq!(
        PendingCaChallenge::issue(&key, &binding, AT, 120, &mut reflected, &mut registry).err(),
        Some(R::Random)
    );
    assert_eq!(reflected.calls, 16);
    Ok(())
}
#[test]
fn a_pending_challenge_is_bound_to_the_selected_profile_and_policy() -> Result<(), TestErrorReason>
{
    let original = authenticated(13)?;
    let changed =
        authenticated_with_policy(13, rmrtd_core::chip_authentication::CaPolicy::ModernOnly)?;
    assert_eq!(original.document_binding(), changed.document_binding());
    assert_ne!(original.key().suite(), changed.key().suite());
    let session = CaSessionBinding::new(&[0x51; 32])?;
    let wire = wires()?
        .into_iter()
        .find(|w| w.case_id == "d13_s1_named_ordinary" && w.wire == "extended")
        .ok_or(TestErrorReason::Fixture)?;
    let row = case(&wire.case_id)?;
    let pending = PendingCaChallenge::issue(
        &original,
        &session,
        AT,
        120,
        &mut Random::new(bytes(&row.terminal_scalar)?),
        &mut Registry::new(),
    )?;
    let mut transport = Transport::new(&wire, true)?;
    assert_eq!(
        pending
            .verify(
                &changed,
                &session,
                &mut transport,
                old(&wire)?,
                wire_mode(&wire),
                || AT
            )
            .err()
            .map(|e| e.reason()),
        Some(R::Binding)
    );
    assert_eq!(transport.calls, 0);
    Ok(())
}
