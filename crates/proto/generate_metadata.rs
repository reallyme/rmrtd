// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum BuildErrorReason {
    #[error("binding output directory is unavailable")]
    Environment,
    #[error("metadata binding generation failed")]
    Generation,
}

pub fn generate() -> Result<(), BuildErrorReason> {
    let output = std::env::var_os("OUT_DIR").ok_or(BuildErrorReason::Environment)?;
    // This projection is generated from the same descriptor as the guarded
    // reader. Ordinary Serde emits the historical nulls and numeric arrays;
    // it never defines field names or structure independently of the schema.
    buffa_build::Config::new()
        .descriptor_set("descriptor/metadata.binpb")
        .files(&["reallyme/rmrtd/metadata/v1/metadata.proto"])
        .out_dir(PathBuf::from(output))
        .generate_views(false)
        .generate_json(false)
        .preserve_unknown_fields(false)
        .skip_debug(&["."])
        .type_attribute(".", "#[derive(::serde::Serialize, ::zeroize::Zeroize)]")
        .message_attribute(".", "#[derive(::zeroize::ZeroizeOnDrop)]")
        .compile()
        .map_err(|_| BuildErrorReason::Generation)
}
