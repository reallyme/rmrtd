// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::support::mutate;
use rmrtd_core::dg::com_version::{LdsVersion, UnicodeVersion};
use rmrtd_core::dg::encoding::LdsEncode;
use rmrtd_core::errors::CmsErrorReason as Reason;
use rmrtd_core::sod::lds::{LdsSecurityObject, LdsSecurityObjectView};
use rmrtd_core::sod::signed_data::CmsDigest;
const V0: &[u8] = include_bytes!("../../../../vectors/cms/lds_v0.der");
const V1: &[u8] = include_bytes!("../../../../vectors/cms/lds_v1.der");
#[test]
fn original_literal_metadata_and_independent_encoding_agree() -> Result<(), Reason> {
    for (raw, versions) in [
        (V0, None),
        (
            V1,
            Some((
                LdsVersion::parse(b"0107").map_err(|_| Reason::LdsVersion)?,
                UnicodeVersion::parse(b"040000").map_err(|_| Reason::LdsVersion)?,
            )),
        ),
    ] {
        let view = LdsSecurityObjectView::parse(raw)?;
        assert_eq!(view.hashes().len(), 2);
        assert_eq!(view.algorithm(), CmsDigest::Sha256);
        assert_eq!(view.versions(), versions);
        view.verify_data_groups(&[(1, b"synthetic DG1"), (2, b"synthetic DG2")])?;
        let hashes = view
            .hashes()
            .iter()
            .map(|hash| (hash.number(), hash.digest()))
            .collect::<Vec<_>>();
        let constructed = LdsSecurityObject::from_hashes(view.algorithm(), &hashes, versions)?;
        assert_eq!(constructed.encode_lds()?.as_slice(), raw);
        assert_eq!(LdsSecurityObject::parse(raw)?.encode_lds()?.as_slice(), raw);
    }
    Ok(())
}
#[test]
fn inventory_digest_lengths_and_versions_are_strict() -> Result<(), Reason> {
    for (path, edit, reason) in [
        (&[0][..], 2, Reason::LdsVersion),
        (&[2, 0, 0][..], 0, Reason::Inventory),
        (&[2, 1, 0][..], 1, Reason::DuplicateDataGroup),
    ] {
        assert_eq!(
            LdsSecurityObjectView::parse(&mutate(V0, path, |n| n.value = vec![edit])?).err(),
            Some(reason)
        );
    }
    assert_eq!(
        LdsSecurityObjectView::parse(&mutate(V0, &[2, 0, 1], |n| n.value = vec![0; 31])?).err(),
        Some(Reason::DigestLength)
    );
    assert_eq!(
        LdsSecurityObjectView::parse(&mutate(V0, &[2], |n| n.children.truncate(1))?).err(),
        Some(Reason::Inventory)
    );
    assert_eq!(
        LdsSecurityObjectView::parse(&mutate(V1, &[0], |n| n.value = vec![0])?).err(),
        Some(Reason::LdsVersion)
    );
    assert_eq!(
        LdsSecurityObjectView::parse(&mutate(V1, &[], |n| n.children.truncate(3))?).err(),
        Some(Reason::LdsVersion)
    );
    assert_eq!(
        LdsSecurityObjectView::parse(&mutate(V1, &[3, 0], |n| n.value = b"01A7".to_vec())?).err(),
        Some(Reason::LdsVersion)
    );
    let view = LdsSecurityObjectView::parse(V0)?;
    assert_eq!(
        view.verify_data_groups(&[(1, b"changed")]),
        Err(Reason::DataGroupDigest)
    );
    assert_eq!(view.verify_data_groups(&[(0, b"")]), Err(Reason::Inventory));
    assert_eq!(
        view.verify_data_groups(&[(1, b"synthetic DG1"), (1, b"synthetic DG1")]),
        Err(Reason::DuplicateDataGroup)
    );
    assert_eq!(view.verify_data_groups(&[(3, b"")]), Err(Reason::Inventory));
    Ok(())
}
#[test]
fn all_truncations_and_constructor_failures_are_checked() {
    for end in 0..V1.len() {
        assert!(LdsSecurityObjectView::parse(&V1[..end]).is_err());
    }
    assert!(matches!(
        LdsSecurityObject::from_hashes(CmsDigest::Sha256, &[], None),
        Err(Reason::Inventory)
    ));
    assert!(matches!(
        LdsSecurityObject::from_hashes(CmsDigest::Sha256, &[(1, &[0; 32]), (1, &[0; 32])], None),
        Err(Reason::DuplicateDataGroup)
    ));
    assert!(matches!(
        LdsSecurityObject::from_hashes(CmsDigest::Sha256, &[(1, &[0; 31]), (2, &[0; 32])], None),
        Err(Reason::DigestLength)
    ));
}
