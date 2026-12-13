// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_cbor::{
    CborError, CborErrorReason, CborValue, MAX_CBOR_DEPTH, decode_dag_cbor, encode_dag_cbor,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[test]
fn signed_integer_extremes_have_independent_known_encodings() -> Result<(), CborError> {
    for (value, expected) in [
        (
            i64::MAX,
            vec![0x1B, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
        ),
        (
            i64::MIN,
            vec![0x3B, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
        ),
        (4_294_967_296, vec![0x1B, 0, 0, 0, 1, 0, 0, 0, 0]),
    ] {
        assert_eq!(
            encode_dag_cbor(&CborValue::Int(value))?.as_slice(),
            expected
        );
        assert_eq!(decode_dag_cbor(&expected)?, CborValue::Int(value));
    }
    assert_eq!(
        decode_dag_cbor(&[0x1B, 0x80, 0, 0, 0, 0, 0, 0, 0]),
        Err(CborError(CborErrorReason::IntegerRange))
    );
    Ok(())
}

#[test]
fn map_order_is_by_encoded_key_length_then_bytes() -> Result<(), CborError> {
    let value = CborValue::Map(vec![
        ("aa".into(), CborValue::Int(2)),
        ("z".into(), CborValue::Int(1)),
    ]);
    let expected = [0xA2, 0x61, b'z', 1, 0x62, b'a', b'a', 2];
    assert_eq!(encode_dag_cbor(&value)?.as_slice(), expected);
    assert!(decode_dag_cbor(&expected).is_ok());
    assert_eq!(
        decode_dag_cbor(&[0xA2, 0x62, b'a', b'a', 2, 0x61, b'z', 1]),
        Err(CborError(CborErrorReason::MapOrder))
    );
    assert_eq!(
        encode_dag_cbor(&CborValue::Map(vec![
            ("a".into(), CborValue::Null),
            ("a".into(), CborValue::Null)
        ])),
        Err(CborError(CborErrorReason::MapOrder))
    );
    Ok(())
}

#[test]
fn noncanonical_arguments_and_extended_simple_values_are_rejected() {
    for bytes in [
        &[0x18, 0x17][..],
        &[0x19, 0, 24],
        &[0x1A, 0, 0, 1, 0],
        &[0x1B, 0, 0, 0, 0, 0, 1, 0, 0],
        &[0x58, 0],
        &[0x98, 0],
        &[0xB8, 0],
    ] {
        assert_eq!(
            decode_dag_cbor(bytes),
            Err(CborError(CborErrorReason::NonMinimal))
        );
    }
    for additional in 0xE0_u8..=0xF7 {
        if [0xF4, 0xF5, 0xF6].contains(&additional) {
            continue;
        }
        assert_eq!(
            decode_dag_cbor(&[additional]),
            Err(CborError(CborErrorReason::UnsupportedType))
        );
    }
    // RFC 8949 3.3 rejects two-byte simple values below 32 as malformed;
    // the strict DAG profile excludes the entire extended-simple family.
    for value in 0_u8..=255 {
        assert_eq!(
            decode_dag_cbor(&[0xF8, value]),
            Err(CborError(CborErrorReason::UnsupportedType))
        );
    }
    for bytes in [
        &[0xF9, 0x3C, 0][..],
        &[0xFA, 0x3F, 0x80, 0, 0],
        &[0xFB, 0x3F, 0xF0, 0, 0, 0, 0, 0, 0],
        &[0xFF],
    ] {
        assert_eq!(
            decode_dag_cbor(bytes),
            Err(CborError(CborErrorReason::UnsupportedType))
        );
    }
}

#[test]
fn resource_limits_precede_allocation_and_recursion() {
    for prefix in [0x5b, 0x7b] {
        assert_eq!(
            decode_dag_cbor(&[prefix, 255, 255, 255, 255, 255, 255, 255, 255]),
            Err(CborError(CborErrorReason::Truncated))
        );
    }
    for prefix in [0x9B, 0xBB] {
        assert_eq!(
            decode_dag_cbor(&[prefix, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]),
            Err(CborError(CborErrorReason::ContainerLength))
        );
    }
    let mut deep = vec![0x81; MAX_CBOR_DEPTH + 1];
    deep.push(0xF6);
    assert_eq!(
        decode_dag_cbor(&deep),
        Err(CborError(CborErrorReason::DepthLimit))
    );
    let mut value = CborValue::Null;
    for _ in 0..=MAX_CBOR_DEPTH {
        value = CborValue::Array(vec![value]);
    }
    assert_eq!(
        encode_dag_cbor(&value),
        Err(CborError(CborErrorReason::DepthLimit))
    );
}

#[test]
fn values_redact_diagnostics_and_implement_drop_zeroization() {
    fn require_drop<T: ZeroizeOnDrop>() {}
    require_drop::<CborValue>();
    let mut value = CborValue::String("private synthetic identity".into());
    assert!(!format!("{value:?}").contains("private synthetic identity"));
    value.zeroize();
    assert!(matches!(&value, CborValue::String(text) if text.is_empty()));
}
