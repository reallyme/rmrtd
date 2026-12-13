// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use crate::passport::ErrorReason;
use std::fmt::{Display, Formatter};
const MAX_ALGORITHM_OID_LEN: usize = 40;

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct AlgorithmOid {
    inner: arrayvec::ArrayString<MAX_ALGORITHM_OID_LEN>,
}

impl AlgorithmOid {
    pub fn new(value: &str) -> Result<Self, ErrorReason> {
        if value.is_empty() || value.len() > MAX_ALGORITHM_OID_LEN {
            return Err(ErrorReason::InvalidLength);
        }
        if value.starts_with('.') || value.ends_with('.') || value.contains("..") {
            return Err(ErrorReason::InvalidInput);
        }
        if !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.')
        {
            return Err(ErrorReason::InvalidInput);
        }
        Ok(Self {
            inner: arrayvec::ArrayString::try_from(value)
                .map_err(|_| ErrorReason::InvalidLength)?,
        })
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.inner.as_str()
    }
}

impl Display for AlgorithmOid {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.inner.as_str())
    }
}

impl std::fmt::Debug for AlgorithmOid {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        Display::fmt(self, f)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CmsAlgorithmContext {
    signature_algorithm_oid: AlgorithmOid,
    signer_digest_algorithm_oid: AlgorithmOid,
    signature_algorithm_parameters_present: bool,
}

impl CmsAlgorithmContext {
    pub fn new(
        signature_algorithm_oid: &str,
        signer_digest_algorithm_oid: &str,
        signature_algorithm_parameters_present: bool,
    ) -> Result<Self, ErrorReason> {
        Ok(Self {
            signature_algorithm_oid: AlgorithmOid::new(signature_algorithm_oid)?,
            signer_digest_algorithm_oid: AlgorithmOid::new(signer_digest_algorithm_oid)?,
            signature_algorithm_parameters_present,
        })
    }

    #[must_use]
    pub fn signature_algorithm_oid(&self) -> &AlgorithmOid {
        &self.signature_algorithm_oid
    }

    #[must_use]
    pub fn signer_digest_algorithm_oid(&self) -> &AlgorithmOid {
        &self.signer_digest_algorithm_oid
    }

    #[must_use]
    pub fn signature_algorithm_parameters_present(&self) -> bool {
        self.signature_algorithm_parameters_present
    }
}

impl Display for CmsAlgorithmContext {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "sig_oid={}, signer_digest_oid={}, params_present={}",
            self.signature_algorithm_oid,
            self.signer_digest_algorithm_oid,
            self.signature_algorithm_parameters_present
        )
    }
}
