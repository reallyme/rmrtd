// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::ValidationFailure;
use buffa::Enumeration;

impl ValidationFailure {
    /// Return the deployed fixed audit code owned by this schema value.
    #[must_use]
    pub fn stable_code(self) -> &'static str {
        match self.proto_name().strip_prefix("VALIDATION_FAILURE_") {
            Some(code) => code,
            None => Self::Unspecified.proto_name(),
        }
    }
}
