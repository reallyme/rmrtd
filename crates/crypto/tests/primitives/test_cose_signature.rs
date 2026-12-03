// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_crypto::primitives::{
    GroupId, PrimitiveErrorReason as Reason, signature_der_to_fixed, signature_fixed_to_der,
};
const CURVES: [(GroupId, usize); 7] = [
    (GroupId::NistP256, 32),
    (GroupId::NistP384, 48),
    (GroupId::NistP521, 66),
    (GroupId::BrainpoolP256, 32),
    (GroupId::BrainpoolP320, 40),
    (GroupId::BrainpoolP384, 48),
    (GroupId::BrainpoolP512, 64),
];
#[test]
fn shared_converter_matches_independent_literal_for_every_supported_curve() -> Result<(), Reason> {
    let der = [48, 6, 2, 1, 1, 2, 1, 1];
    for (curve, width) in CURVES {
        let mut raw = vec![0; width * 2];
        raw[width - 1] = 1;
        raw[width * 2 - 1] = 1;
        assert_eq!(signature_der_to_fixed(curve, &der)?.as_slice(), raw);
        assert_eq!(signature_fixed_to_der(curve, &raw)?.as_slice(), der);
    }
    Ok(())
}
#[test]
fn shared_converter_rejects_invalid_framing_scalars_widths_and_unsupported_domains() {
    for (curve, width) in CURVES {
        for der in [
            &[48, 6, 2, 1, 0, 2, 1, 1][..],
            &[48, 6, 2, 1, 255, 2, 1, 1],
            &[48, 7, 2, 2, 0, 1, 2, 1, 1],
            &[48, 6, 2, 1, 1, 2, 1, 1, 0],
        ] {
            assert_eq!(
                signature_der_to_fixed(curve, der).err(),
                Some(Reason::SignatureEncoding)
            );
        }
        for raw in [
            vec![0; width * 2],
            vec![255; width * 2],
            vec![1; width * 2 + 1],
        ] {
            assert_eq!(
                signature_fixed_to_der(curve, &raw).err(),
                Some(Reason::SignatureEncoding)
            );
        }
    }
    for group in [
        GroupId::NistP192,
        GroupId::NistP224,
        GroupId::BrainpoolP192,
        GroupId::BrainpoolP224,
        GroupId::Dh1024Q160,
    ] {
        assert_eq!(
            signature_der_to_fixed(group, &[48, 6, 2, 1, 1, 2, 1, 1]).err(),
            Some(Reason::Unsupported)
        );
    }
}

#[cfg(feature = "host-crypto")]
#[test]
fn shared_scalar_limits_match_all_registered_orders_and_accept_high_s() -> Result<(), Reason> {
    use rmrtd_crypto::primitives::{GroupProvider, HostGroupProvider};
    for (group, width) in CURVES {
        let params = HostGroupProvider.parameters(group)?;
        let order = params.order();
        let mut raw = vec![0; width * 2];
        raw[width - 1] = 1;
        raw[width..].copy_from_slice(order);
        assert_eq!(
            signature_fixed_to_der(group, &raw).err(),
            Some(Reason::SignatureEncoding)
        );
        raw[width * 2 - 1] = raw[width * 2 - 1]
            .checked_sub(1)
            .ok_or(Reason::Arithmetic)?;
        let encoded = signature_fixed_to_der(group, &raw)?;
        assert_eq!(signature_der_to_fixed(group, &encoded)?.as_slice(), raw);
    }
    Ok(())
}
