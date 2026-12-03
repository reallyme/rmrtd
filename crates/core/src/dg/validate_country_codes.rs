// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
// Offline registry checked 2026-11-12 against UN M49 and UNCTAD ISO tables.
// ICAO Doc 9303 Part 3, section 5 supplies exceptional authority/nationality
// codes. UTO is an explicitly supported specimen code, never issuer trust.
// Registry provenance and update policy are recorded in docs/DG1.md.

const ISO_ALPHA3_CODES: [&str; 249] = [
    "ABW", "AFG", "AGO", "AIA", "ALA", "ALB", "AND", "ARE", "ARG", "ARM", "ASM", "ATA", "ATF",
    "ATG", "AUS", "AUT", "AZE", "BDI", "BEL", "BEN", "BES", "BFA", "BGD", "BGR", "BHR", "BHS",
    "BIH", "BLM", "BLR", "BLZ", "BMU", "BOL", "BRA", "BRB", "BRN", "BTN", "BVT", "BWA", "CAF",
    "CAN", "CCK", "CHE", "CHL", "CHN", "CIV", "CMR", "COD", "COG", "COK", "COL", "COM", "CPV",
    "CRI", "CUB", "CUW", "CXR", "CYM", "CYP", "CZE", "DEU", "DJI", "DMA", "DNK", "DOM", "DZA",
    "ECU", "EGY", "ERI", "ESH", "ESP", "EST", "ETH", "FIN", "FJI", "FLK", "FRA", "FRO", "FSM",
    "GAB", "GBR", "GEO", "GGY", "GHA", "GIB", "GIN", "GLP", "GMB", "GNB", "GNQ", "GRC", "GRD",
    "GRL", "GTM", "GUF", "GUM", "GUY", "HKG", "HMD", "HND", "HRV", "HTI", "HUN", "IDN", "IMN",
    "IND", "IOT", "IRL", "IRN", "IRQ", "ISL", "ISR", "ITA", "JAM", "JEY", "JOR", "JPN", "KAZ",
    "KEN", "KGZ", "KHM", "KIR", "KNA", "KOR", "KWT", "LAO", "LBN", "LBR", "LBY", "LCA", "LIE",
    "LKA", "LSO", "LTU", "LUX", "LVA", "MAC", "MAF", "MAR", "MCO", "MDA", "MDG", "MDV", "MEX",
    "MHL", "MKD", "MLI", "MLT", "MMR", "MNE", "MNG", "MNP", "MOZ", "MRT", "MSR", "MTQ", "MUS",
    "MWI", "MYS", "MYT", "NAM", "NCL", "NER", "NFK", "NGA", "NIC", "NIU", "NLD", "NOR", "NPL",
    "NRU", "NZL", "OMN", "PAK", "PAN", "PCN", "PER", "PHL", "PLW", "PNG", "POL", "PRI", "PRK",
    "PRT", "PRY", "PSE", "PYF", "QAT", "REU", "ROU", "RUS", "RWA", "SAU", "SDN", "SEN", "SGP",
    "SGS", "SHN", "SJM", "SLB", "SLE", "SLV", "SMR", "SOM", "SPM", "SRB", "SSD", "STP", "SUR",
    "SVK", "SVN", "SWE", "SWZ", "SXM", "SYC", "SYR", "TCA", "TCD", "TGO", "THA", "TJK", "TKL",
    "TKM", "TLS", "TON", "TTO", "TUN", "TUR", "TUV", "TWN", "TZA", "UGA", "UKR", "UMI", "URY",
    "USA", "UZB", "VAT", "VCT", "VEN", "VGB", "VIR", "VNM", "VUT", "WLF", "WSM", "YEM", "ZAF",
    "ZMB", "ZWE",
];

const ICAO_EXTENSION_CODES: [&str; 29] = [
    "ANT", "D<<", "EUE", "GBD", "GBN", "GBO", "GBP", "GBS", "NTZ", "RKS", "UNA", "UNK", "UNO",
    "UTO", "XBA", "XCC", "XCE", "XCO", "XDC", "XEC", "XES", "XIM", "XMP", "XOM", "XPO", "XXA",
    "XXB", "XXC", "XXX",
];

/// Classification of a registered wire code; it is not a country-equivalence claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MrzCountryKind {
    Iso,
    ExceptionalState,
    BritishStatus,
    Organization,
    NationalityStatus,
    Reserved,
    Specimen,
    Deprecated,
    Erased,
}

#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct MrzCountryCode {
    index: u16,
}
impl MrzCountryCode {
    pub fn parse(code: &str) -> Result<Self, crate::errors::MrzErrorReason> {
        let index = ISO_ALPHA3_CODES
            .iter()
            .chain(ICAO_EXTENSION_CODES.iter())
            .position(|item| *item == code)
            .ok_or(crate::errors::MrzErrorReason::UnknownCountry)?;
        Ok(Self {
            index: u16::try_from(
                index
                    .checked_add(1)
                    .ok_or(crate::errors::MrzErrorReason::ArithmeticOverflow)?,
            )
            .map_err(|_| crate::errors::MrzErrorReason::ArithmeticOverflow)?,
        })
    }
    pub fn as_str(&self) -> &'static str {
        ISO_ALPHA3_CODES
            .iter()
            .chain(ICAO_EXTENSION_CODES.iter())
            .nth(usize::from(self.index).checked_sub(1).unwrap_or(usize::MAX))
            .copied()
            .unwrap_or("")
    }
    pub fn kind(&self) -> MrzCountryKind {
        match self.as_str() {
            "" => MrzCountryKind::Erased,
            "ANT" | "NTZ" => MrzCountryKind::Deprecated,
            "D<<" | "RKS" => MrzCountryKind::ExceptionalState,
            "GBD" | "GBN" | "GBO" | "GBP" | "GBS" => MrzCountryKind::BritishStatus,
            "XXA" | "XXB" | "XXC" | "XXX" => MrzCountryKind::NationalityStatus,
            "EUE" => MrzCountryKind::Reserved,
            "UTO" => MrzCountryKind::Specimen,
            _ if usize::from(self.index) > ISO_ALPHA3_CODES.len() => MrzCountryKind::Organization,
            _ => MrzCountryKind::Iso,
        }
    }
}
impl std::fmt::Debug for MrzCountryCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MrzCountryCode([REDACTED])")
    }
}
/// Frozen supported registry; recognition is separate from issuer trust or nationality equality.
pub fn supported_mrz_codes() -> impl Iterator<Item = &'static str> {
    ISO_ALPHA3_CODES.into_iter().chain(ICAO_EXTENSION_CODES)
}

#[cfg(test)]
#[path = "tests/test_country_codes.rs"]
mod tests;
