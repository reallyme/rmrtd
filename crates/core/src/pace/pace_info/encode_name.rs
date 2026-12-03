// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
use super::PaceInfo;
use crate::security::infos::{Agreement, Mapping, SymmetricSuite};

impl PaceInfo {
    /// Render the registered name from the validated algorithm descriptor.
    pub fn protocol_oid_string(&self) -> String {
        // ICAO Doc 9303-11 9.2.3 assigns these name components. Received text
        // cannot introduce an unknown or inconsistent display branch.
        let mut name = String::from("id-PACE-");
        name.push_str(match self.algorithms.agreement {
            Agreement::Dh => "DH",
            Agreement::Ecdh => "ECDH",
        });
        name.push('-');
        name.push_str(match self.algorithms.mapping {
            Mapping::Generic => "GM",
            Mapping::Integrated => "IM",
            Mapping::ChipAuthentication => "CAM",
        });
        name.push('-');
        name.push_str(match self.algorithms.suite {
            SymmetricSuite::Tdes => "3DES-CBC-CBC",
            SymmetricSuite::Aes128 => "AES-CBC-CMAC-128",
            SymmetricSuite::Aes192 => "AES-CBC-CMAC-192",
            SymmetricSuite::Aes256 => "AES-CBC-CMAC-256",
        });
        name
    }
}
