// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::errors::ErrorReason;
use thiserror::Error;

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum PaceProtocolError {
    #[error("PACE protocol failure at step {step}: {reason}")]
    Failed { step: i32, reason: ErrorReason },
    #[error("PACE protocol failure at step {step} with status word {status_word:#06X}: {reason}")]
    FailedWithStatusWord {
        step: i32,
        status_word: u16,
        reason: ErrorReason,
    },
}

impl PaceProtocolError {
    #[must_use]
    pub fn with_step(step: i32, reason: ErrorReason) -> Self {
        Self::Failed { step, reason }
    }

    #[must_use]
    pub fn with_status_word(step: i32, status_word: u16, reason: ErrorReason) -> Self {
        Self::FailedWithStatusWord {
            step,
            status_word,
            reason,
        }
    }

    #[must_use]
    pub fn step(&self) -> i32 {
        match self {
            Self::Failed { step, .. } => *step,
            Self::FailedWithStatusWord { step, .. } => *step,
        }
    }

    #[must_use]
    pub fn status_word(&self) -> Option<u16> {
        match self {
            Self::Failed { .. } => None,
            Self::FailedWithStatusWord { status_word, .. } => Some(*status_word),
        }
    }

    #[must_use]
    pub fn reason(&self) -> ErrorReason {
        match self {
            Self::Failed { reason, .. } => *reason,
            Self::FailedWithStatusWord { reason, .. } => *reason,
        }
    }
}
