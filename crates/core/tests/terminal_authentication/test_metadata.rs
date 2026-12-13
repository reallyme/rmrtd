// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{TestErrorReason, cases, hex};
use proptest::prelude::{any, prop_assert, proptest};
use rmrtd_core::terminal_authentication::{
    CvcCertificateView, CvcDate, CvcReferenceView, CvcRights, CvcRole, CvcaFileView, MAX_CVC_BYTES,
    TaAlgorithm, TaErrorReason as R,
};
use serde::Deserialize;

#[test]
fn reference_fields_preserve_latin1_and_boundaries() -> Result<(), TestErrorReason> {
    for (raw, mnemonic, sequence) in [
        (b"DE00001".as_slice(), b"".as_slice(), b"00001".as_slice()),
        (b"DE123456789AB123", b"123456789", b"AB123"),
        (b"DE\xe400001", b"\xe4", b"00001"),
    ] {
        let reference = CvcReferenceView::parse(raw)?;
        assert_eq!(reference.country(), b"DE");
        assert_eq!(reference.mnemonic(), mnemonic);
        assert_eq!(reference.sequence(), sequence);
        assert_eq!(reference.encoded(), raw);
    }
    for raw in [
        b"DE0000".as_slice(),
        b"deTEST00001",
        b"DETEST0000a",
        b"DE\x1f00001",
        b"DE\x7f00001",
        b"DE\x9f00001",
        b"DE123456789000001",
    ] {
        assert_eq!(CvcReferenceView::parse(raw).err(), Some(R::Reference));
    }
    Ok(())
}
#[test]
fn unpacked_bcd_dates_have_real_calendar_semantics() -> Result<(), TestErrorReason> {
    assert_eq!(
        CvcDate::parse(&[2, 4, 0, 2, 2, 9])?,
        CvcDate::from_ymd(2024, 2, 29)?
    );
    assert_eq!(
        CvcDate::parse(&[0, 0, 0, 1, 0, 1])?,
        CvcDate::from_ymd(2000, 1, 1)?
    );
    assert_eq!(
        CvcDate::parse(&[9, 9, 1, 2, 3, 1])?,
        CvcDate::from_ymd(2099, 12, 31)?
    );
    for raw in [
        vec![2, 5, 0, 2, 2, 9],
        vec![2, 4, 1, 3, 0, 1],
        vec![2, 4, 0, 1, 3, 2],
        vec![0x24, 1, 1],
        b"240101".to_vec(),
        vec![2, 4, 0, 1, 0, 1, 0],
    ] {
        assert_eq!(CvcDate::parse(&raw), Err(R::Date));
    }
    assert_eq!(CvcDate::from_ymd(2100, 1, 1), Err(R::Date));
    Ok(())
}
#[test]
fn rights_use_set_inclusion_including_the_empty_request() {
    let rights = [
        CvcRights::NONE,
        CvcRights::DG3,
        CvcRights::DG4,
        CvcRights::DG3_AND_DG4,
    ];
    for granted in rights {
        for requested in rights {
            assert_eq!(
                granted.allows(requested),
                granted.bits() & requested.bits() == requested.bits()
            );
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileCorpus {
    schema_version: u32,
    cases: Vec<FileCase>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileCase {
    id: String,
    encoded: String,
    current: String,
    previous: Option<String>,
}
#[test]
fn ef_cvca_is_exactly_padded_and_keeps_current_previous_order() -> Result<(), TestErrorReason> {
    let corpus: FileCorpus = serde_json::from_str(include_str!(
        "../../../../vectors/terminal_authentication/cvca.json"
    ))
    .map_err(|_| TestErrorReason::Fixture)?;
    assert_eq!(corpus.schema_version, 1);
    assert_eq!(corpus.cases.len(), 5);
    for case in corpus.cases {
        let raw = hex(&case.encoded)?;
        let file = CvcaFileView::parse(&raw)?;
        assert_eq!(file.current().encoded(), hex(&case.current)?, "{}", case.id);
        assert_eq!(
            file.previous().map(|p| p.encoded()),
            case.previous.as_deref().map(hex).transpose()?.as_deref()
        );
        for end in 0..raw.len() {
            assert_eq!(CvcaFileView::parse(&raw[..end]).err(), Some(R::Length));
        }
        let mut trailing = raw.clone();
        trailing.push(0);
        assert_eq!(CvcaFileView::parse(&trailing).err(), Some(R::Length));
    }
    let mut bad = [0u8; 36];
    bad[..9].copy_from_slice(b"\x42\x07DE00001");
    bad[35] = 1;
    assert_eq!(CvcaFileView::parse(&bad).err(), Some(R::Structure));
    bad[35] = 0;
    bad[9..18].copy_from_slice(b"\x42\x07DE00001");
    assert_eq!(CvcaFileView::parse(&bad).err(), Some(R::Duplicate));
    Ok(())
}
#[test]
fn all_certificate_fields_preserve_the_exact_signed_body() -> Result<(), TestErrorReason> {
    for case in cases()? {
        let root = hex(&case.root)?;
        let parsed = CvcCertificateView::parse(&root)?;
        assert_eq!(parsed.role(), CvcRole::Cvca);
        assert_eq!(parsed.body(), hex(&case.bodies[0])?);
        assert_eq!(parsed.encoded(), root);
        let last = case
            .chain
            .len()
            .checked_sub(1)
            .ok_or(TestErrorReason::Fixture)?;
        let raw = hex(&case.chain[last])?;
        let parsed = CvcCertificateView::parse(&raw)?;
        assert_eq!(parsed.role(), CvcRole::InspectionSystem);
        assert_eq!(
            parsed.key().algorithm(),
            TaAlgorithm::from_oid_value(&hex(&case.algorithm)?)?
        );
        assert_eq!(parsed.key().algorithm().is_ec(), case.domain.is_some());
        assert_eq!(
            parsed.body(),
            hex(case.bodies.last().ok_or(TestErrorReason::Fixture)?)?
        );
        assert!(!parsed.key().has_domain_parameters());
    }
    Ok(())
}
#[test]
fn every_truncated_certificate_and_trailing_byte_is_rejected() -> Result<(), TestErrorReason> {
    for case in cases()?
        .iter()
        .filter(|c| matches!(c.id.as_str(), "ec_d12_s3" | "rsa_3072_s6"))
    {
        for encoded in std::iter::once(&case.root).chain(case.chain.iter()) {
            let raw = hex(encoded)?;
            for end in 0..raw.len() {
                assert!(
                    CvcCertificateView::parse(&raw[..end]).is_err(),
                    "{} {end}",
                    case.id
                );
            }
            let mut raw = raw;
            raw.push(0);
            assert_eq!(CvcCertificateView::parse(&raw).err(), Some(R::Structure));
        }
    }
    assert_eq!(
        CvcCertificateView::parse(&vec![
            0;
            MAX_CVC_BYTES
                .checked_add(1)
                .ok_or(TestErrorReason::Fixture)?
        ])
        .err(),
        Some(R::Size)
    );
    Ok(())
}
proptest! {
    #[test]
    fn untrusted_bounded_bytes_never_panic(raw in proptest::collection::vec(any::<u8>(),0..4200)) {
        let _=CvcReferenceView::parse(&raw);let _=CvcDate::parse(&raw);let _=CvcaFileView::parse(&raw);let parsed=CvcCertificateView::parse(&raw);
        if raw.len()>MAX_CVC_BYTES {prop_assert!(matches!(parsed,Err(R::Size)));}
    }
}
