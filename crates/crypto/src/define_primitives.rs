// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Bounded protocol primitives; `host-crypto` explicitly enables native adapters.
#[path = "primitives/parse_der.rs"]
mod der;
#[path = "primitives/compute_digest.rs"]
mod digest;
#[path = "primitives/derive_keys.rs"]
mod kdf;
#[path = "primitives/allocate_octets.rs"]
pub(crate) mod octets;
#[path = "primitives/validate_padding.rs"]
mod padding;
#[path = "primitives/recover_signature.rs"]
mod recovery;
#[path = "primitives/verify_signature.rs"]
mod signature;
pub use crypto_sha2_256::{Sha2_256Digest, digest as sha256};
pub use digest::{DigestAlgorithm, digest_parts};
pub use kdf::{
    DerivedKey, DesParity, KdfSuite, KeyPurpose, SecretBytes, SeedLength, derive_key, key_seed,
};
pub use octets::{UnsignedIntegerView, align_unsigned, partition, trim_leading_zeroes};
pub use padding::{PaddingBlock, pad_method2, unpad_method2};
pub use recovery::{RecoveredMessageView, recover_partial_message};
pub use rmrtd_types::PrimitiveErrorReason;
pub use signature::{EcdsaSignatureView, UncompressedPointView, encode_uncompressed_point};
pub const MAX_PRIMITIVE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_INTEGER_BYTES: usize = 1024;
pub const MAX_EC_COORDINATE_BYTES: usize = 66;

#[path = "primitives/derive_groups.rs"]
mod groups;
pub use groups::{DomainParameters, GroupId, GroupProvider};
#[cfg(feature = "host-crypto")]
#[path = "primitives/derive_host_groups.rs"]
mod host_groups;
#[cfg(feature = "host-crypto")]
pub use host_groups::HostGroupProvider;

#[path = "primitives/parse_public_dh.rs"]
mod public_dh;
#[path = "primitives/parse_public_key.rs"]
mod public_key;
pub use public_dh::DhPublicParametersView;
#[path = "primitives/verify_ec.rs"]
pub(crate) mod software_ec;
#[path = "primitives/verify.rs"]
mod verification;
pub use public_key::{ExplicitEcParametersView, PublicKeyAlgorithm, PublicKeyInfoView};
pub use verification::{
    SignatureScheme, SignatureVerifier, SoftwareSignatureVerifier, VerificationPolicy,
};
#[cfg(feature = "host-crypto")]
#[path = "primitives/verify_host_signature.rs"]
mod host_signature;
#[cfg(feature = "host-crypto")]
pub use host_signature::HostSignatureVerifier;

#[cfg(feature = "host-crypto")]
#[path = "primitives/inspect_host_key.rs"]
mod host_key;
#[cfg(feature = "host-crypto")]
pub use host_key::{EcDomainEncoding, ValidatedPublicKeyInfo, encode_ec_public_key_info};

#[path = "primitives/compute_symmetric.rs"]
mod symmetric;
pub use symmetric::{BlockMode, CipherDirection, MacAlgorithm, cipher_no_padding, compute_mac};

#[path = "primitives/convert_signature.rs"]
mod cose_signature;
pub use cose_signature::{signature_der_to_fixed, signature_fixed_to_der};

#[path = "primitives/verify_pss.rs"]
mod pss;
pub use pss::PssParameters;
