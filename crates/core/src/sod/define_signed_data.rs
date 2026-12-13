// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Bounded CMS evidence and explicit authenticity/trust capabilities.
#[path = "signed_data/select_algorithms.rs"]
mod algorithms;
#[path = "signed_data/parse_attributes.rs"]
mod attributes;
#[path = "signed_data/parse_certificate.rs"]
mod certificate;
#[cfg(feature = "host-crypto")]
#[path = "signed_data/parse_crl.rs"]
mod crl;
#[cfg(feature = "host-crypto")]
#[path = "signed_data/parse_crl_view.rs"]
mod crl_view;
#[cfg(feature = "host-crypto")]
pub use crl::HostCmsCrls;
#[cfg(feature = "host-crypto")]
pub(crate) use crl::{CrlCheck, MAX_CRLS};
#[path = "signed_data/parse_fields.rs"]
pub(crate) mod fields;
#[path = "signed_data/create_owned.rs"]
pub(crate) mod owned;
#[cfg(feature = "host-crypto")]
#[path = "signed_data/adapt_provider.rs"]
mod provider;
#[cfg(feature = "host-crypto")]
#[path = "signed_data/verify_trust.rs"]
mod trust;
#[path = "signed_data/verify.rs"]
mod verification;
#[path = "signed_data/parse_view.rs"]
mod view;
pub use crate::errors::CmsErrorReason;
pub use algorithms::{CmsDigest, CmsSignature, PssParameters};
pub use owned::SignedData;
#[cfg(feature = "host-crypto")]
pub use provider::HostCmsCrypto;
#[cfg(feature = "host-crypto")]
pub use trust::HostCmsTrust;
pub use verification::{
    AuthenticatedContent, CmsCryptoProvider, CmsPolicy, CmsRevocationPolicy, CmsRevocationProvider,
    CmsRevocationStatus, CmsTrustEvidence, CmsTrustProvider, RevocationUnavailable,
    SignatureVerifiedContent,
};
pub use view::{CmsContentType, SignedDataView, SignerIdentifierView};
pub const MAX_CMS_BYTES: usize = 64 * 1024;
pub const MAX_CMS_CONTENT_BYTES: usize = 32 * 1024;
pub const MAX_CMS_CERTIFICATE_BYTES: usize = 8 * 1024;
pub const MAX_CMS_CERTIFICATES: usize = 8;
pub const MAX_CMS_ATTRIBUTES: usize = 16;
pub const MAX_CMS_ATTRIBUTE_BYTES: usize = 8 * 1024;
pub const MAX_CMS_SIGNATURE_BYTES: usize = 1024;

#[path = "signed_data/adapt_crypto.rs"]
mod crypto_bridge;
pub use crypto_bridge::ProviderCmsCrypto;
