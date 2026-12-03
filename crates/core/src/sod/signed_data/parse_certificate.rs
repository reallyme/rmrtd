// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{CmsErrorReason as Reason, SignerIdentifierView};
use x509_parser::extensions::ParsedExtension;
use x509_parser::prelude::parse_x509_certificate;
pub(super) fn select<'a>(
    certificates: &[&'a [u8]],
    sid: &SignerIdentifierView<'_>,
) -> Result<&'a [u8], Reason> {
    let mut selected = None;
    for raw in certificates {
        let (remaining, certificate) =
            parse_x509_certificate(raw).map_err(|_| Reason::Certificate)?;
        if !remaining.is_empty() {
            return Err(Reason::Certificate);
        }
        let matches = match sid {
            SignerIdentifierView::IssuerAndSerial { issuer, serial } => {
                certificate.issuer().as_raw() == *issuer
                    && trim(certificate.raw_serial()) == trim(serial)
            }
            SignerIdentifierView::SubjectKeyIdentifier(id) => {
                let mut found = None;
                for extension in certificate.extensions() {
                    if let ParsedExtension::SubjectKeyIdentifier(value) =
                        extension.parsed_extension()
                    {
                        if found.is_some() {
                            return Err(Reason::Certificate);
                        }
                        found = Some(value.0);
                    }
                }
                found == Some(*id)
            }
        };
        if matches {
            if selected.is_some() {
                return Err(Reason::AmbiguousSigner);
            }
            selected = Some(*raw);
        }
    }
    selected.ok_or(Reason::MissingSigner)
}
fn trim(value: &[u8]) -> &[u8] {
    if value.first() == Some(&0) && value.len() > 1 {
        &value[1..]
    } else {
        value
    }
}
