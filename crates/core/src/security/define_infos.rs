// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Strict metadata parsing and explicit use-policy boundaries for SecurityInfos.
#[path = "infos/parse_collection.rs"]
mod collection;
#[path = "infos/parse_compression.rs"]
mod compression;
pub(crate) use compression::compress_public;
#[path = "infos/parse_domain.rs"]
mod domain;
#[path = "infos/parse_entry.rs"]
mod entry;
#[path = "infos/parse_fields.rs"]
mod fields;
#[path = "infos/create_owned.rs"]
mod owned;
#[cfg(feature = "host-crypto")]
#[path = "infos/adapt_provider.rs"]
mod provider;
#[path = "infos/define_registry.rs"]
mod registry;
#[path = "infos/validate.rs"]
mod validation;
pub use crate::errors::SecurityInfoErrorReason;
pub use collection::SecurityInfosView;
pub use domain::{DhDomainView, DomainEncoding, DomainParametersView, EcDomainView};
pub use entry::{FileReference, SecurityInfoView};
pub use owned::{SecurityInfoRecord, SecurityInfos};
#[cfg(feature = "host-crypto")]
pub use provider::StandardDomainRegistry;
pub use registry::{Agreement, Mapping, SecurityProtocol, StandardDomain, SymmetricSuite};
pub use validation::{DomainValidator, SecurityInfoLocation, SecurityInfoPolicy};
pub const MAX_SECURITY_INFOS_BYTES: usize = 16 * 1024;
pub const MAX_SECURITY_INFO_BYTES: usize = 8 * 1024;
pub const MAX_SECURITY_INFOS: usize = 64;
pub const MAX_DOMAIN_BYTES: usize = 4096;
pub const MAX_DIRECTORY_BYTES: usize = 4096;

#[path = "infos/adapt_groups.rs"]
mod shared_groups;
pub(crate) use shared_groups::{
    group as shared_group, identify as identify_shared_domain, oid as shared_curve_oid,
};
