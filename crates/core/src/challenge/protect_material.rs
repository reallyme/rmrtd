// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::memory::{FixedSecret8, FixedSecret32};
use secrecy::ExposeSecret;
#[derive(Debug, Clone, PartialEq, Eq, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub enum ServerNonce {
    ActiveAuthentication(FixedSecret8),
    ChipAuthentication(FixedSecret32),
}

impl ServerNonce {
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::ActiveAuthentication(value) => value.expose_secret().as_slice(),
            Self::ChipAuthentication(value) => value.expose_secret().as_slice(),
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.as_slice().len()
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        match self {
            Self::ActiveAuthentication(value) => value.as_mut_slice(),
            Self::ChipAuthentication(value) => value.as_mut_slice(),
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        false
    }
}
