// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#[path = "generated/mod.rs"]
mod generated;

pub use generated::reallyme::rmrtd::android::v1::{
    PassportReadDiagnostic, PassportReadEvidence, PassportReadFailure, ReadDiagnosticKind,
    ReadFailureReason, ReadStage,
};

pub use generated::reallyme::rmrtd::issuance::v1::{
    __buffa::oneof::issuance_validation_result::Outcome as IssuanceOutcome,
    ActiveAuthenticationProof, ChipAuthenticationProof, IssuanceErrorReason, IssuanceRequest,
    IssuanceValidationResult, IssuanceVerified, PassportEvidence,
};

pub use generated::reallyme::rmrtd::claims::v1::{
    ClaimDerivations, ClaimInput, ClaimRecord, ClaimTag, FingerprintKey, FingerprintRecord,
};
pub use generated::reallyme::rmrtd::scan::v1::{
    ActiveAuthenticationStatus, AuthenticationKeyStatus, CheckStatus, PassportScanReport,
    ScanErrorReason,
};
pub use generated::reallyme::rmrtd::truststore::v1::{
    ArtifactPath, DocumentSignerIndex, RevocationListIndex, RevokedSerialIndex, Serial,
    TruststoreIndex,
};

#[path = "resolve_error_code.rs"]
mod resolve_error_code;

pub use generated::reallyme::rmrtd::audit::v1::{Audit, AuditRecord, ValidationFailure};

/// Passport and certificate metadata with protected strings.
pub use generated::reallyme::rmrtd::metadata::v1 as metadata;

/// Generated serializers for the metadata JSON contract.
#[path = "define_metadata_json.rs"]
pub mod metadata_json;

pub use generated::reallyme::rmrtd::codec::v1::IssuanceCodecErrorReason;
