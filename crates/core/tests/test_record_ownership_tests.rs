// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use rmrtd_core::dg::encoding::LdsEncode;
use rmrtd_core::dg::records::{MAX_OWNED_RECORDS, OwnedRecords};
use rmrtd_core::errors::{BerTlvErrorReason, DataGroupValidationError};
use rmrtd_core::memory::{MAX_FACE_LEN, SensitiveBytes};
use rmrtd_core::models::{
    EncodedImage, ImageDimensions, ImageError, ImageErrorReason, ImageMimeType, ImageType,
};
use zeroize::ZeroizeOnDrop;

#[test]
fn images_own_complete_bytes_and_export_independent_protected_buffers() -> Result<(), ImageError> {
    assert_eq!(ImageMimeType::Jpeg.as_str(), "image/jpeg");
    assert_eq!(ImageMimeType::Jpeg2000.as_str(), "image/jp2");
    assert_eq!(ImageMimeType::Wsq.as_str(), "image/x-wsq");
    let mut source = vec![1, 2, 3, 4];
    let image = EncodedImage::new(
        ImageType::Portrait,
        Some(ImageMimeType::Jpeg),
        Some(ImageDimensions::new(640, 480)?),
        20,
        4,
        &source,
    )?;
    source.fill(0);
    assert_eq!(image.payload(), [1, 2, 3, 4]);
    assert_eq!(image.record_length(), 20);
    assert_eq!(image.dimensions().map(ImageDimensions::width), Some(640));
    assert_eq!(image.kind(), ImageType::Portrait);
    assert_eq!(image.mime(), Some(ImageMimeType::Jpeg));
    let copy = image.copy_payload();
    drop(image);
    assert_eq!(copy.as_slice(), [1, 2, 3, 4]);
    fn protected<T: ZeroizeOnDrop>(_: &T) {}
    protected(&copy);
    let empty = EncodedImage::new(ImageType::Unknown, None, None, 0, 0, &[])?;
    protected(&empty);
    assert!(empty.payload().is_empty());
    assert!(!format!("{empty:?}").contains("payload"));
    Ok(())
}
#[test]
fn image_metadata_and_payload_boundaries_are_explicit() {
    assert!(!std::mem::needs_drop::<ImageError>());
    assert!(!std::mem::needs_drop::<rmrtd_core::parsing::asn1::Asn1Error>());
    assert!(matches!(
        ImageDimensions::new(0, 1),
        Err(ImageError(ImageErrorReason::InvalidDimensions))
    ));
    for (record, declared, data, reason) in [
        (0, 1, vec![1], ImageErrorReason::InvalidRecordLength),
        (1, 2, vec![1], ImageErrorReason::PayloadLengthMismatch),
        (
            MAX_FACE_LEN + 1,
            MAX_FACE_LEN + 1,
            vec![0; MAX_FACE_LEN + 1],
            ImageErrorReason::PayloadTooLarge,
        ),
    ] {
        assert!(
            matches!(EncodedImage::new(ImageType::Finger,None,None,record,declared,&data),Err(ImageError(actual)) if actual == reason)
        );
    }
}
#[test]
fn records_preserve_order_repeats_empty_and_owner_lifetimes() -> Result<(), DataGroupValidationError>
{
    let records = OwnedRecords::collect([
        SensitiveBytes::from_vec(vec![2]),
        SensitiveBytes::from_vec(vec![1]),
        SensitiveBytes::from_vec(vec![2]),
    ])?;
    assert_eq!(records.len(), 3);
    assert_eq!(
        records
            .as_slice()
            .iter()
            .map(|item| item.as_slice()[0])
            .collect::<Vec<_>>(),
        [2, 1, 2]
    );
    let empty = OwnedRecords::<SensitiveBytes>::collect([])?;
    assert!(empty.is_empty());
    assert!(
        OwnedRecords::collect((0..MAX_OWNED_RECORDS).map(|_| SensitiveBytes::default())).is_ok()
    );
    assert!(matches!(
        OwnedRecords::collect((0..=MAX_OWNED_RECORDS).map(|_| SensitiveBytes::default())),
        Err(DataGroupValidationError::BerTlv(
            BerTlvErrorReason::TooManyChildren
        ))
    ));
    Ok(())
}
#[test]
fn all_records_are_destroyed_on_count_failure() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    struct Record(Arc<AtomicUsize>);
    impl Drop for Record {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    impl ZeroizeOnDrop for Record {}
    let count = Arc::new(AtomicUsize::new(0));
    let result = OwnedRecords::collect((0..=MAX_OWNED_RECORDS).map(|_| Record(Arc::clone(&count))));
    assert!(result.is_err());
    assert_eq!(count.load(Ordering::SeqCst), 65);
}
#[test]
fn lds_encoding_exports_received_envelope_without_reconstruction()
-> Result<(), DataGroupValidationError> {
    let raw = [0x61, 3, 0x04, 1, 0xA5];
    let buffer = rmrtd_core::DataGroupBuffer::new(&raw)?;
    let exported = buffer.encode_lds()?;
    drop(buffer);
    assert_eq!(exported.as_slice(), raw);
    Ok(())
}

#[test]
fn constructing_lds_envelopes_has_independent_length_and_wire_tag_vectors()
-> Result<(), DataGroupValidationError> {
    use rmrtd_core::dg::encoding::encode_lds_envelope;
    for (size, header) in [
        (127, vec![0x61, 127]),
        (128, vec![0x61, 0x81, 128]),
        (255, vec![0x61, 0x81, 255]),
        (256, vec![0x61, 0x82, 1, 0]),
        (65535, vec![0x61, 0x82, 255, 255]),
        (65536, vec![0x61, 0x83, 1, 0, 0]),
    ] {
        let body = SensitiveBytes::from_vec(vec![0xA5; size]);
        let result = encode_lds_envelope(0x61, &body)?;
        assert_eq!(&result[..header.len()], header);
        assert_eq!(&result[header.len()..], body.as_slice());
    }
    assert_eq!(
        encode_lds_envelope(0x5F01, &[1])?.as_slice(),
        [0x5F, 1, 1, 1]
    );
    for invalid in [0, 0x5F80, 0x6001] {
        assert!(encode_lds_envelope(invalid, &[]).is_err());
    }
    Ok(())
}
