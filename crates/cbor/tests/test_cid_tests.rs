// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_cbor::CborError;

use rmrtd_cbor::CborValue;
use rmrtd_cbor::{compute_cid_dag_cbor, encode_dag_cbor, is_valid_cid_string, verify_dag_cbor_cid};

#[test]
fn deterministic_cid_for_same_input() -> Result<(), CborError> {
    let v = CborValue::Map(vec![
        ("a".into(), CborValue::Int(1)),
        ("b".into(), CborValue::Bool(true)),
    ]);

    let b1 = encode_dag_cbor(&v)?;
    let b2 = encode_dag_cbor(&v)?;

    let cid1 = compute_cid_dag_cbor(&b1);
    let cid2 = compute_cid_dag_cbor(&b2);

    assert_eq!(cid1, cid2);
    Ok(())
}

#[test]
fn different_inputs_produce_different_cids() -> Result<(), CborError> {
    let cid1 = compute_cid_dag_cbor(&encode_dag_cbor(&CborValue::Int(1))?);
    let cid2 = compute_cid_dag_cbor(&encode_dag_cbor(&CborValue::Int(2))?);
    assert_ne!(cid1, cid2);
    Ok(())
}

#[test]
fn verify_matching_cid() -> Result<(), CborError> {
    let v = CborValue::Map(vec![("hello".into(), CborValue::String("world".into()))]);
    let bytes = encode_dag_cbor(&v)?;
    let cid = compute_cid_dag_cbor(&bytes);

    let (ok, _, _) = verify_dag_cbor_cid(&cid, &bytes)?;
    assert!(ok);
    Ok(())
}

#[test]
fn detect_cid_mismatch() -> Result<(), CborError> {
    let b1 = encode_dag_cbor(&CborValue::Int(1))?;
    let b2 = encode_dag_cbor(&CborValue::Int(2))?;

    let cid_wrong = compute_cid_dag_cbor(&b2);
    let (ok, _, _) = verify_dag_cbor_cid(&cid_wrong, &b1)?;

    assert!(!ok);
    Ok(())
}

#[test]
fn cid_syntax_validation() -> Result<(), CborError> {
    let v = encode_dag_cbor(&CborValue::Int(123))?;
    let cid = compute_cid_dag_cbor(&v);

    assert!(is_valid_cid_string(&cid));
    assert!(!is_valid_cid_string("not-a-cid"));
    Ok(())
}

#[test]
fn random_payloads_produce_valid_cids() -> Result<(), CborError> {
    for i in 0..50 {
        let v = CborValue::Map(vec![("data".into(), CborValue::Bytes(vec![i; 32]))]);
        let cid = compute_cid_dag_cbor(&encode_dag_cbor(&v)?);
        assert!(is_valid_cid_string(&cid));
    }
    Ok(())
}
