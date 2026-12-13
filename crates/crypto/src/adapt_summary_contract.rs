// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::x509::{CertificateItem, X509CertificateSummary};
use rmrtd_proto::{metadata as wire, metadata_json as json};
use rmrtd_types::passport::ErrorReason;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

impl From<&X509CertificateSummary> for json::X509CertificateSummary {
    fn from(value: &X509CertificateSummary) -> Self {
        Self {
            fingerprint_sha1: value.fingerprint_sha1.clone(),
            issuer_name: value.issuer_name.clone(),
            subject_name: value.subject_name.clone(),
            serial_number: value.serial_number.clone(),
            signature_algorithm: value.signature_algorithm.clone(),
            public_key_algorithm: value.public_key_algorithm.clone(),
            not_before: value.not_before.clone(),
            not_after: value.not_after.clone(),
            pem: value.pem.clone(),
        }
    }
}

impl From<wire::X509CertificateSummary> for X509CertificateSummary {
    fn from(value: wire::X509CertificateSummary) -> Self {
        Self {
            fingerprint_sha1: value.fingerprint_sha1.as_str().to_owned(),
            issuer_name: value.issuer_name.as_str().to_owned(),
            subject_name: value.subject_name.as_str().to_owned(),
            serial_number: value.serial_number.as_str().to_owned(),
            signature_algorithm: value.signature_algorithm.as_str().to_owned(),
            public_key_algorithm: value.public_key_algorithm.as_str().to_owned(),
            not_before: value.not_before.as_str().to_owned(),
            not_after: value.not_after.as_str().to_owned(),
            pem: value.pem.as_str().to_owned(),
        }
    }
}

impl Serialize for X509CertificateSummary {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        json::X509CertificateSummary::from(self)
            .serialize(serializer)
            .map_err(|_| serde::ser::Error::custom(ErrorReason::EncodeFailed))
    }
}
impl<'de> Deserialize<'de> for X509CertificateSummary {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        wire::X509CertificateSummary::deserialize(deserializer)
            .map(Self::from)
            .map_err(|_| serde::de::Error::custom(ErrorReason::DecodeFailed))
    }
}

macro_rules! schema_enum {
    ($($name:ident),+ $(,)?) => {
        impl From<CertificateItem> for json::certificate_item::Value {
            fn from(value: CertificateItem) -> Self {
                match value { $(CertificateItem::$name => Self::$name,)+ }
            }
        }
        impl From<wire::certificate_item::Value> for CertificateItem {
            fn from(value: wire::certificate_item::Value) -> Self {
                match value { $(wire::certificate_item::Value::$name => Self::$name,)+ }
            }
        }
    };
}
schema_enum!(
    Fingerprint,
    IssuerName,
    SubjectName,
    SerialNumber,
    SignatureAlgorithm,
    PublicKeyAlgorithm,
    NotBefore,
    NotAfter
);

impl Serialize for CertificateItem {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        json::certificate_item::Value::from(*self)
            .serialize(serializer)
            .map_err(|_| serde::ser::Error::custom(ErrorReason::EncodeFailed))
    }
}
impl<'de> Deserialize<'de> for CertificateItem {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        wire::certificate_item::Value::deserialize(deserializer)
            .map(Self::from)
            .map_err(|_| serde::de::Error::custom(ErrorReason::DecodeFailed))
    }
}
