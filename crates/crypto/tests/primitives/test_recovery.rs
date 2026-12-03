// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_crypto::primitives::{
    DigestAlgorithm as Digest, PrimitiveErrorReason as Reason, recover_partial_message,
};
fn block() -> Result<Vec<u8>, Reason> {
    let digest =
        hex::decode("a9993e364706816aba3e25717850c26c9cd0d89d").map_err(|_| Reason::Der)?;
    let mut out = vec![0x6A, b'a'];
    out.extend(digest);
    out.push(0xBC);
    Ok(out)
}
#[test]
fn literal_partial_recovery_and_hash_binding_are_separate() -> Result<(), Reason> {
    let raw = block()?;
    let view = recover_partial_message(&raw, Digest::Sha1)?;
    assert_eq!(view.message(), b"a");
    view.verify_unrecovered(b"bc")?;
    assert_eq!(
        view.verify_unrecovered(b"changed"),
        Err(Reason::RecoveryDigest)
    );
    assert!(format!("{view:?}").contains("[REDACTED]"));
    Ok(())
}
#[test]
fn full_header_padding_and_explicit_hash_trailer_are_validated() -> Result<(), Reason> {
    let raw = block()?;
    let mut explicit = raw.clone();
    explicit.pop();
    explicit.extend([0x33, 0xCC]);
    recover_partial_message(&explicit, Digest::Sha1)?.verify_unrecovered(b"bc")?;
    let mut padded = vec![0x6B, 0xBB, 0xBA];
    padded.extend_from_slice(&raw[1..]);
    recover_partial_message(&padded, Digest::Sha1)?.verify_unrecovered(b"bc")?;
    padded[1] = 0;
    assert_eq!(
        recover_partial_message(&padded, Digest::Sha1).err(),
        Some(Reason::RecoveryHeader)
    );
    explicit[22] = 0x34;
    assert_eq!(
        recover_partial_message(&explicit, Digest::Sha1).err(),
        Some(Reason::RecoveryTrailer)
    );
    for header in [0, 0x4A, 0x4B, 0x60, 0x6F, 0x7A] {
        let mut malformed = raw.clone();
        malformed[0] = header;
        assert_eq!(
            recover_partial_message(&malformed, Digest::Sha1).err(),
            Some(Reason::RecoveryHeader)
        );
    }
    Ok(())
}
#[test]
fn no_message_truncated_digest_and_oversize_recovery_are_rejected() -> Result<(), Reason> {
    let raw = block()?;
    for end in 0..raw.len() {
        assert!(recover_partial_message(&raw[..end], Digest::Sha1).is_err());
    }
    let mut empty = vec![0x6A];
    empty.extend([0; 20]);
    empty.push(0xBC);
    assert_eq!(
        recover_partial_message(&empty, Digest::Sha1).err(),
        Some(Reason::Length)
    );
    assert_eq!(
        recover_partial_message(&[0; 1025], Digest::Sha1).err(),
        Some(Reason::Size)
    );
    Ok(())
}
