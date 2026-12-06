<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<div align="center">

# rMRTD

**Rust library for parsing and verifying machine-readable travel documents**

[![CI](https://github.com/reallyme/rmrtd/actions/workflows/rust-ci.yml/badge.svg)](https://github.com/reallyme/rmrtd/actions/workflows/rust-ci.yml)
[![crates.io](https://img.shields.io/crates/v/rmrtd.svg)](https://crates.io/crates/rmrtd)
[![Licence](https://img.shields.io/badge/licence-MIT%20OR%20Apache--2.0-blue)](LICENSE-MIT)

</div>

rMRTD is a Rust library for ICAO machine-readable travel documents (MRTDs) and
electronic MRTDs (eMRTDs).

- Parse and validate machine-readable zones (MRZ), Logical Data Structure (LDS)
  files, and biometric records.
- Verify document signatures and data-group integrity, and evaluate issuer trust
  and revocation status.
- Establish chip access using Basic Access Control (BAC) and PACE, with protected
  APDU exchanges through secure messaging.
- Perform Active Authentication, Chip Authentication, and Terminal Authentication
  (TA v1 / EAC v1).
- Return typed results for application-defined acceptance policies.

Applications supply APDU transport, cryptographic providers where required,
trust material, randomness, and clocks. They also own camera capture, NFC hardware
access, user interfaces, platform lifecycle, and native FFI. Document authenticity,
live-chip evidence, and holder identity are separate decisions.

## Application scope

rMRTD currently implements ICAO Doc 9303 document and chip application profiles,
including electronic passports and compatible national identity cards and
residence documents.

National electronic identity applications may share APDU transport, cryptographic
mechanisms, and security protocols with ICAO eMRTDs while defining different
application structures, identity attributes, and access-control requirements.

rMRTD supports shared mechanisms such as PACE and EAC v1 for the ICAO eMRTD
profiles described here. National eID applications and their semantics,
including the German BSI eID profile, are outside the current implementation
scope, along with EAC v2, ISO mdoc, and digital wallet credential presentation.

## Quick start

The crates require Rust 1.100.1 or later and use edition 2024. Rust 1.100.1 is
also the pinned development and validation toolchain.

From a source checkout, run the [MRZ example](crates/core/examples/parse_mrz.rs).

```sh
cargo run -p rmrtd-core --example parse_mrz --locked
```

The parsing helper returns a typed document layout for a synthetic TD3 MRZ
using default features.

```rust
use rmrtd::core::DataGroupValidationError;
use rmrtd::core::dg::mrz_info::{MrzDocumentType, parse_mrz_text};

fn parse_document_layout() -> Result<MrzDocumentType, DataGroupValidationError> {
    let mrz = parse_mrz_text(concat!(
        "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<\n",
        "L898902C36UTO7408122F1204159ZE184226B<<<<<10",
    ))?;
    Ok(mrz.document_type())
}

fn main() -> Result<(), DataGroupValidationError> {
    parse_document_layout().map(|_layout| ())
}
```

### Rust dependencies

Add the `rmrtd` facade as your application dependency. Review API compatibility
when upgrading pre-1.0 releases.

```toml
[dependencies]
rmrtd = "0.1.0"
```

The default feature configuration uses portable parsing and crypto providers.
Enable `host-crypto` for OpenSSL-backed host and truststore capabilities. The
issuance verifier in `rmrtd::proto_codec` requires that feature. Request
construction and encoding are portable.

The facade re-exports each component crate by name. Use `rmrtd::core` for document
and chip protocols, `rmrtd::proto` for generated messages, and `rmrtd::proto_codec`
for issuance encoding and verification.

Mobile applications supply their verification provider and CSCA trust anchors.
Full server-side truststore ingestion is a host capability. See the
[contract and provider boundaries](contracts/README.md) and
[server verification guide](SERVER-CHECKS.md).

### Integration examples and tests

| Task | Example or test |
| --- | --- |
| Parse an MRZ | [Runnable MRZ example](crates/core/examples/parse_mrz.rs) |
| Parse DG1 and DG2 | [Synthetic LDS records](crates/core/tests/test_synthetic_lds_vector_tests.rs) |
| Verify EF.SOD and evaluate issuer trust | [CMS signatures, certificate paths, and revocation](crates/core/tests/cms/test_verification.rs) |
| Establish a BAC session | [BAC worked exchange](crates/core/tests/bac/test_protocol.rs) |
| Establish a PACE session | [PACE worked exchanges](crates/core/tests/pace/test_standards.rs) |
| Verify live-chip evidence | [Verifier-issued AA challenges](crates/core/tests/active_authentication/test_server.rs) · [Verifier-owned CA exchanges](crates/core/tests/chip_authentication/test_server.rs) |
| Verify a server-side issuance request | [Binary Protobuf and ProtoJSON verification](crates/proto-codec/tests/test_issuance_wire.rs) |

## Standards

[ICAO Doc 9303](https://www.icao.int/publications/doc-series/doc-9303) provides
the MRTD document, chip, and issuer-trust profiles. Related references include
[BSI TR-03110](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TR03110/BSI_TR-03110_Part-1_V2-2.pdf?__blob=publicationFile#page=1)
for the passport EAC v1 profile,
[ISO/IEC 7816-4](https://www.iso.org/standard/77180.html) for card commands,
[ITU-T X.690](https://www.itu.int/rec/T-REC-X.690/en) for BER and DER,
and [ISO/IEC 19794 and 39794](https://www.iso.org/committee/313770/x/catalogue/)
for biometric records. See [Standards and profiles](STANDARDS.md) for editions,
amendments, sections, and implementation limits.

## Coverage

The tables describe implemented library profiles. Algorithm availability and
acceptance depend on the selected provider, document metadata, and application
policy. Legacy algorithms require explicit policy approval.

### Protocols and verification

| Capability | Implemented profile | Automated tests |
| --- | --- | --- |
| Basic Access Control (BAC) | MRZ-derived keys and a 3DES protected channel | [BAC](crates/core/tests/bac/) |
| PACE Generic Mapping (GM) | DH and ECDH; 3DES and AES suites | [Worked examples and suite matrix](crates/core/tests/pace/test_standards.rs) |
| PACE Integrated Mapping (IM) | DH and ECDH; selected standardised domains and 3DES/AES suites | [IM transcripts and boundaries](crates/core/tests/pace/test_integrated.rs) |
| PACE Chip Authentication Mapping (CAM) | ECDH/AES; mapping-key verification against issuer-authenticated security information | [CAM issuer and transcript checks](crates/core/tests/pace/test_cam.rs) |
| APDUs and secure messaging | Short and extended APDUs; 3DES/AES protection, authenticated responses, bounded file reads | [Card I/O](crates/core/tests/card_io/) · [Secure messaging](crates/core/tests/secure_messaging/) |
| Passive authentication | CMS/SOD signatures, exact received-DG digests, issuer chains and revocation policy | [CMS](crates/core/tests/cms/) · [Truststore](crates/core/tests/test_truststore_loader_interop_tests.rs) |
| Active Authentication (AA) | RSA message recovery and ECDSA; verifier-issued challenge binding | [AA signatures, challenges and transport](crates/core/tests/active_authentication/) |
| Chip Authentication (CA) | Version 1; DH/ECDH, authenticated DG14 keys and new-channel confirmation | [CA metadata, exchanges and verifier state](crates/core/tests/chip_authentication/) |
| Terminal Authentication (TA v1 / EAC v1) | Passport profile covering card-verifiable certificate chains, access rights, and the terminal challenge exchange | [TA certificates and protocol](crates/core/tests/terminal_authentication/) |

PACE accepts MRZ and CAN passwords. PIN and PUK require the explicit BSI extended
password policy. See the [chip protocol guide](docs/CHIP_PROTOCOLS.md) for policy
and evidence boundaries.

### MRTD document formats

| File or data group | Content coverage | Details |
| --- | --- | --- |
| EF.COM and EF.SOD | LDS versions and inventory; signed data-group digest inventory | [LDS files](docs/LDS.md) |
| DG1 / MRZ | TD1, TD2 and TD3 layouts; check digits, country codes and caller-supplied date policy | [MRZ](docs/DG1.md) |
| DG2 / face | ISO/IEC 19794-5:2005 and selected ISO/IEC 39794-5 profiles | [Face records](docs/DG2.md) |
| DG3 / fingerprint | ISO/IEC 19794-4:2005 and selected ISO/IEC 39794-4 profiles | [Fingerprint records](docs/DG3.md) |
| DG4 / iris | ISO/IEC 19794-6:2005 and selected ISO/IEC 39794-6 profiles | [Iris records](docs/DG4.md) |
| DG5 and DG7 | Displayed portraits, signatures and marks; encoded image framing and header inspection | [Displayed images](docs/DISPLAYED_IMAGES.md) |
| DG11 and DG12 | Additional personal and document details, dates and name containers | [Document details](docs/DOCUMENT_DETAILS.md) |
| DG14 and DG15 | Security information, algorithm and domain metadata, and authentication public keys | [Security information](docs/SECURITY_INFOS.md) |
| EF.CardAccess and EF.CardSecurity | PACE/EAC metadata and the signed security-information container | [Security information](docs/SECURITY_INFOS.md) |
| DG6 | Reserved; recognised with an unsupported result | [Reserved group](docs/DISPLAYED_IMAGES.md) |
| DG8, DG9, DG10, DG13 and DG16 | Inventory identifiers recognised; content parsing unsupported | [Data-group coverage](DG_COMPLIANCE_CHECKLIST.md) |

DG2, DG3 and DG4 share [biometric container validation](docs/BIOMETRIC_CONTAINERS.md).
Image framing and header inspection are separate from pixel decoding, biometric
matching and holder authentication. Camera capture, OCR and image display belong
to the integrating application.

## Conformance evidence

| Evidence | What it establishes | Repository evidence |
| --- | --- | --- |
| Standards worked examples | Agreement with published inputs and expected results | [BAC](crates/core/tests/bac/test_protocol.rs) · [PACE](crates/core/tests/pace/test_standards.rs) |
| Synthetic fixtures | Expected parsing, validation, and failure behaviour for controlled inputs | [Test vectors](vectors/README.md) |
| Independent implementation comparisons | Interoperability evidence for the implementations and cases exercised | [Independently generated CMS fixtures](vectors/cms/build_fixtures.py) · [Rust verification tests](crates/core/tests/cms/test_verification.rs) |
| Official conformance vectors | Agreement with the specific cases supplied by a standards body or agency | [Optional local BSI corpus](ATTRIBUTION.md#conformance-data) |
| Accredited conformance testing | Formal external assessment of a specified implementation and profile | Separate assessment |

Implementation coverage and automated test results do not constitute formal
ICAO, BSI or ISO certification. Integrating applications must qualify the
physical documents, NFC devices, platforms, and providers they intend to use.
See the [conformance map](conformance/ICAO_BSI_CONTROL_MAPPING.md) and
[CI checks](.github/workflows/rust-ci.yml).

## Verification boundaries

Parsing, document signature validity, data-group integrity, issuer trust,
revocation, freshness, and live-chip evidence are separate outcomes. Applications
select the required checks and supply trust anchors, evaluation time, revocation
material, and acceptance policy. A successful chip read alone does not establish
document authenticity or holder identity.

Verification preserves the original received data-group bytes for SOD digest
checks. For server verification, AA must answer a verifier-issued, expiring,
one-time challenge. CA requires the verifier to retain the private agreement
state and confirm the new protected channel through the injected transport.
Replaying a client-supplied CA or PACE-CAM transcript does not independently prove
a live-chip interaction. Document support for these protocols varies. See
[passive authentication](docs/PASSIVE_AUTHENTICATION.md) and
[chip authentication](docs/CHIP_PROTOCOLS.md).

Sensitive byte buffers use zeroising Rust owners. Selected keys and text use
secret wrappers, and diagnostics for these owners redact the payload. Typed
validation errors avoid embedding passport contents. Callers own exported
copies and must supply any guard pages, memory locking, or swap controls their
deployment requires.

Zeroisation covers the owned buffers when their cleanup runs. Copies may
remain in registers, stack frames, foreign providers, operating system buffers,
or crash dumps. The [memory model](SECURITY_MEMORY_MODEL.md) describes ownership
and erasure limits. The [release validation guide](docs/RELEASE_READINESS.md)
describes cleanup qualification for the specific compiler, target, features,
and optimisation profile being shipped.

## Protobuf

Protobuf defines the application boundary for requests, verification results,
truststore indexes, and audit records. The schema defines field numbers, enum
values, and presence rules once, so readers and verifier services can generate
typed bindings in their own languages. Rust uses bindings generated by ReallyMe
Buffa, and Buf checks schema compatibility in CI. Binary Protobuf and generated
ProtoJSON feed the same issuance validation path.

Passport data groups, SODs, certificates, and chip messages retain their original
standard encodings. The verifier uses the exact received data-group bytes for
signature-backed digest checks. Claims and fingerprints use deterministic CBOR
where their digest contract requires it. See the [Protobuf contract](contracts/README.md)
for the schemas and binding tools.

## Architecture

| Crate | Responsibility |
| --- | --- |
| `rmrtd` | Public facade with named re-exports and feature selection |
| `rmrtd-core` | MRTD document schemas, parsing, protocol state, and validation policy |
| `rmrtd-crypto` | Shared crypto integration and optional OpenSSL host adapters |
| `rmrtd-types` | Protected domain values and deterministic typed errors |
| `rmrtd-cbor` | Deterministic CBOR and DAG-CBOR claim and artefact adapters |
| `rmrtd-proto` | Versioned application schemas and generated Rust messages |
| `rmrtd-proto-codec` | Validated conversion, issuance request encoding, and result mapping |

The workspace uses ReallyMe Codec, COSE, and Crypto for shared encoding and
cryptographic operations. MRTD document schemas, protocol policy, and validation
decisions remain here.

## Development

Run the following locked checks from the repository root. Use nextest 0.9.152 for
unit and integration tests, with a separate documentation-test step.

```sh
cargo fmt --all --check
CARGO_BUILD_JOBS=2 cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
CARGO_BUILD_JOBS=2 cargo nextest run --workspace --all-features --locked --test-threads 4
CARGO_BUILD_JOBS=2 cargo test --workspace --all-features --doc --locked
```

For schema changes, run `bash scripts/check_protobuf_contract.sh` with the pinned
Buf and Buffa tools described in the [contract guide](contracts/README.md#contract-tooling).
The [test vectors](vectors/README.md) describe retained fixtures. The
[release guide](docs/RELEASE_READINESS.md) covers dependency, licence, platform,
and release-policy checks. Follow the [repository privacy policy](docs/REPOSITORY_PRIVACY.md)
before committing or preparing artefacts.

External contributors must accept the ReallyMe Contributor License Agreement
before their contributions can be merged. See the
[ReallyMe contribution guidelines](https://github.com/reallyme/.github/blob/main/CONTRIBUTING.md#contributor-license-agreement).

## Security

Follow the [ReallyMe security policy](https://github.com/reallyme/.github/blob/main/SECURITY.md)
for private vulnerability reporting. Exclude passport identity data, biometric
images, credentials, and private keys from reports.

## Licence

The project source code is licensed under either the [MIT License](LICENSE-MIT)
or the [Apache License, Version 2.0](LICENSE-APACHE), at your option.

Third-party test fixtures, reference data, and externally sourced materials
remain subject to their respective licence terms and attribution notices.
See [ATTRIBUTION.md](ATTRIBUTION.md) and the [test vector guide](vectors/README.md).

Copyright © 2026 ReallyMe Technologies Limited. See [NOTICE](NOTICE).
