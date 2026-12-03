// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{SodCmsComponents, SodSignerIdentifier};
use crate::errors::{CmsErrorReason, PassportValidationError};
use crate::memory::SensitiveBytes;
use crate::sod::signed_data::{SignedData, SignerIdentifierView};
use x509_parser::prelude::parse_x509_certificate;

/// Compatibility projection for inspection; these fields convey no authentication.
pub fn parse_sod_cms_components(raw: &[u8]) -> Result<SodCmsComponents, PassportValidationError> {
    super::validate_sod(raw).map_err(|source| PassportValidationError::DataGroupValidation {
        group: crate::errors::DataGroupId::Sod,
        source,
    })?;
    let owner = SignedData::parse_sod(raw)?;
    let view = owner.view()?;
    let algorithm = super::super::signed_data::fields::algorithm(
        crate::parsing::asn1::DerValue::parse(view.signature_algorithm_der())
            .map_err(|_| CmsErrorReason::Der)?,
    )?;
    let signature_algorithm_oid = rmrtd_crypto::protocol_primitives::decode_oid_value(algorithm.0)
        .map_err(|_| CmsErrorReason::Der)?;
    let (_, certificate) = parse_x509_certificate(view.signer_certificate())
        .map_err(|_| CmsErrorReason::Certificate)?;
    // Every copied evidence field enters the erasing owner before another
    // fallible step, so an allocation failure clears the partial projection.
    let mut out = SodCmsComponents {
        encapsulated_content: Vec::new(),
        encapsulated_content_type_oid: view.content_type().oid().into(),
        encapsulated_content_digest_algorithm_oid: view.digest().oid().into(),
        signer_digest_algorithm_oid: view.digest().oid().into(),
        signed_attributes_der_set: Vec::new(),
        message_digest_from_signed_attributes: SensitiveBytes::from_vec(Vec::new()),
        signature: Vec::new(),
        signature_algorithm_oid,
        signature_algorithm_parameters_der: None,
        signer_public_key_spki_der: Vec::new(),
        signer_identifier: SodSignerIdentifier::SubjectKeyIdentifier(SensitiveBytes::from_vec(
            Vec::new(),
        )),
    };
    assign(&mut out.encapsulated_content, view.content())?;
    let attrs = view.signed_attributes_der()?;
    assign(&mut out.signed_attributes_der_set, &attrs)?;
    out.message_digest_from_signed_attributes =
        crate::sod::signed_data::owned::copy(view.message_digest())?;
    assign(&mut out.signature, view.signature())?;
    if let Some(params) = algorithm.1 {
        out.signature_algorithm_parameters_der = Some(Vec::new());
        if let Some(target) = out.signature_algorithm_parameters_der.as_mut() {
            assign(target, params.encoded())?;
        }
    }
    assign(
        &mut out.signer_public_key_spki_der,
        certificate.public_key().raw,
    )?;
    out.signer_identifier = match view.signer_identifier() {
        SignerIdentifierView::SubjectKeyIdentifier(ski) => {
            SodSignerIdentifier::SubjectKeyIdentifier(crate::sod::signed_data::owned::copy(ski)?)
        }
        SignerIdentifierView::IssuerAndSerial { issuer, serial } => {
            let mut sid = SodSignerIdentifier::IssuerAndSerialNumber {
                issuer_der: Vec::new(),
                serial_number_der: Vec::new(),
            };
            if let SodSignerIdentifier::IssuerAndSerialNumber {
                issuer_der,
                serial_number_der,
            } = &mut sid
            {
                assign(issuer_der, issuer)?;
                let encoded = crate::dg::encoding::encode_lds_envelope(2, serial)
                    .map_err(|_| CmsErrorReason::Size)?;
                assign(serial_number_der, &encoded)?;
            }
            sid
        }
    };
    Ok(out)
}
fn assign(target: &mut Vec<u8>, raw: &[u8]) -> Result<(), CmsErrorReason> {
    target
        .try_reserve_exact(raw.len())
        .map_err(|_| CmsErrorReason::Allocation)?;
    target.extend_from_slice(raw);
    Ok(())
}
