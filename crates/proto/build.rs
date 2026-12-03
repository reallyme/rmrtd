// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#[path = "generate_metadata.rs"]
mod generate_metadata;

fn main() -> Result<(), generate_metadata::BuildErrorReason> {
    generate_metadata::generate()
}
