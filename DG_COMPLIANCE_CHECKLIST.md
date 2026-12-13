<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Per-DG Compliance Checklist

This checklist describes RMRTD's supported ICAO data groups and verification checks. See the [LDS guide](docs/LDS.md) for file-level verification.

## Core LDS Files

| Item | Key checks | Status | Evidence |
| --- | --- | --- | --- |
| `COM` | LDS versions, data-group inventory, field order and bounds | Implemented | [COM tests](crates/core/tests/test_com_conformance_tests.rs) |
| `SOD` | CMS signatures, document-signer trust and data-group digest verification | Implemented | [Passive authentication](docs/PASSIVE_AUTHENTICATION.md) |
| `CardAccess` | SecurityInfos parsing, size limits and PACE metadata | Implemented | [SecurityInfos](docs/SECURITY_INFOS.md) |

## Data Groups

| DG | Key checks | Status | Evidence |
| --- | --- | --- | --- |
| `DG1` | TD1, TD2 and TD3 MRZ layouts, check digits, country codes and caller-supplied date policy | Implemented | [DG1 and MRZ](docs/DG1.md) |
| `DG2` | Shared CBEFF framing, exact FAC/010 and modern face schemas, all BITs/landmarks and explicit image-header inspection | Implemented for selected legacy and modern profiles | [Face records](docs/DG2.md) |
| `DG3` | Exact FIR/010 and modern fingerprint schemas, mixed BITs/subtypes, protected evidence, issuer data and explicit inspection | Implemented for selected legacy and modern profiles | [Fingerprint records](docs/DG3.md) |
| `DG4` | Exact legacy IIR/010 and modern iris metadata, mixed BITs, coherent eye identity, protected evidence and issuer data | Implemented for selected legacy and modern profiles | [Iris records](docs/DG4.md) |
| `DG5` | Strict displayed portrait framing/counts, protected evidence and explicit header inspection | Implemented | [Displayed images](docs/DISPLAYED_IMAGES.md) |
| `DG6` | Reserved LDS1 group with typed unsupported disposition | Recognized only | [Reserved DG6](docs/DISPLAYED_IMAGES.md) |
| `DG7` | Strict signature/mark tags, bounded counts/bytes and explicit header inspection | Implemented | [Displayed images](docs/DISPLAYED_IMAGES.md) |
| `DG8`, `DG9`, `DG10`, `DG13`, `DG16` | File identifiers can appear in an inventory | Content parsing unsupported | [LDS guide](docs/LDS.md) |
| `DG11` | Exact field/name containers, UTF-8, dates, conditional details and protected evidence | Implemented | [Additional details](docs/DOCUMENT_DETAILS.md) |
| `DG12` | Exact fields, valid dates/timestamps, names and protected unverified images | Implemented | [Additional details](docs/DOCUMENT_DETAILS.md) |
| `DG14` | Exact known SecurityInfos, retained unknown evidence, typed domain/key metadata and explicit use policy | Implemented for selected profile | [SecurityInfos](docs/SECURITY_INFOS.md) |
| `DG15` | Public key extraction and algorithm support detection | Implemented | [Public-key decoding](docs/SECURITY_INFOS.md) |

DG2, DG3, and DG4 share [biometric container](docs/BIOMETRIC_CONTAINERS.md) validation.

## Authentication and Anti-Cloning

| Control area | Key checks | Status | Evidence |
| --- | --- | --- | --- |
| Active Authentication (AA) | DG15 public key based signature verification | Implemented | full validation tests |
| RSA ISO9796-2 compatibility | legacy recovery-path verification with vectors | Implemented | vector + full validation tests |
| Chip Authentication (CA) nonce proof | nonce MAC verification bound to server challenge | Implemented | challenge/vector tests |
| Server challenge lifecycle | `challenge_id`, issuance/expiry/consumed, replay rejection | Implemented | challenge state tests |

## Server Truststore Parsing (Server Runtime)

| Control area | Key checks | Status | Evidence |
| --- | --- | --- | --- |
| ICAO truststore artifact loading | Load the ICAO truststore artifact set (`masterList.pem`, `dsc/by_ski`, `crl/by_issuer`, and index files) into typed model | Implemented | truststore loader interop tests |
| DSC extraction/indexing | Parse DSC DER, extract SKI/issuer/serial/fingerprint, key by SKI | Implemented | truststore unit + interop tests |
| CRL extraction/indexing | Parse CRL DER, extract issuer hash, `thisUpdate`/`nextUpdate`, fingerprint, revoked serials | Implemented | truststore unit + property tests |
| Revocation decision primitives | Resolve DSC and evaluate revoked serial presence with typed outcomes/errors | Implemented | truststore revocation tests |

Scope note: this section describes server-runtime truststore processing only. It is not a mobile on-device requirement.
