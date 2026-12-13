<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<div align="center">

# rMRTD

**Rust library for reading, authenticating and verifying ICAO Doc 9303 electronic travel documents**

[![CI](https://github.com/reallyme/rmrtd/actions/workflows/ci.yml/badge.svg)](https://github.com/reallyme/rmrtd/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/rmrtd.svg)](https://crates.io/crates/rmrtd)
[![docs.rs](https://docs.rs/rmrtd/badge.svg)](https://docs.rs/rmrtd)
[![MSRV 1.100.1](https://img.shields.io/badge/MSRV-1.100.1-blue)](Cargo.toml)
[![Licence](https://img.shields.io/badge/licence-MIT%20OR%20Apache--2.0-blue)](LICENSE-MIT)

</div>

rMRTD reads ICAO Doc 9303 electronic machine-readable travel documents (eMRTDs),
including ePassports and compatible identity cards and residence documents.
It parses machine-readable zones (MRZ), Logical Data Structure (LDS) files and
biometric record structure. It implements Basic Access Control (BAC), Password
Authenticated Connection Establishment (PACE), secure messaging, and Passive,
Active, Chip and Terminal Authentication. Typed outcomes let applications
apply their own acceptance policies.

Applications supply transport for application protocol data units (APDUs), trust
material, randomness, clocks and cryptographic providers where required. They
own camera capture, NFC hardware access, user interfaces, platform lifecycle,
native foreign function interfaces (FFI) and biometric matching.
Document authenticity, live-chip evidence, and holder identity are separate
decisions. National eID applications with distinct document models and access
rules require a separate implementation.

## Quick start

Add the `rmrtd` facade to your application. The workspace uses Rust edition 2024
and declares Rust 1.100.1 as its minimum supported Rust version (MSRV). CI also
builds and tests with [Rust 1.100.1](https://blog.rust-lang.org/2026/11/27/Rust-1.100.1/),
the toolchain pinned for source checkouts.

```toml
[dependencies]
rmrtd = "0.1"
```

This example prints the layout of a synthetic TD3 MRZ.

```rust
use rmrtd::core::DataGroupValidationError;
use rmrtd::core::dg::mrz_info::parse_mrz_text;

fn main() -> Result<(), DataGroupValidationError> {
    let mrz = parse_mrz_text(concat!(
        "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<\n",
        "L898902C36UTO7408122F1204159ZE184226B<<<<<10",
    ))?;
    println!("{:?}", mrz.document_type());
    Ok(())
}
```

From a source checkout, run the [MRZ example](crates/core/examples/parse_mrz.rs)
or the [signed synthetic document verification test](crates/proto-codec/tests/test_issuance_wire.rs).
The verification test supplies synthetic document bytes, a trust anchor,
revocation evidence valid at the test clock, and a verifier challenge. It
exercises the application credential-issuance verifier with binary Protobuf and
ProtoJSON requests.

```sh
cargo run -p rmrtd-core --example parse_mrz --locked
cargo test -p rmrtd-proto-codec --features host-crypto --locked --test test_issuance_wire \
  both_transports_verify_the_signed_document_and_return_identical_binary_results -- --exact
```

### Features and integration

| Configuration | Capabilities and application inputs |
| --- | --- |
| Default configuration | The facade enables zero optional features by default. Portable parsing, chip protocol logic and supported cryptographic primitives are available. To authenticate Cryptographic Message Syntax (CMS) evidence, supply a `CmsCryptoProvider` and a `CmsTrustProvider`. |
| `host-crypto` | Adds OpenSSL-backed certificate path validation, certificate revocation list (CRL) processing, host truststore ingestion, and the `rmrtd::proto_codec` verifier for passport evidence submitted for application credential issuance. Request construction and encoding are available with the default features. |
| Mobile integration | Supply NFC/APDU transport, trust anchors, and any verification providers required by your integration. |
| Server verification | Enable `host-crypto` to use the supplied host verifier. Provision trust anchors and revocation evidence, and supply the verification clock and challenge state. |

## Protocol coverage

Algorithm availability and acceptance depend on the protocol, provider,
document metadata and application policy. The default CMS verification policy
rejects SHA-1 signatures. `CmsPolicy::allow_older_sod_profiles()` permits
supported historical signatures. The host's [signature-only SOD helper](crates/core/src/sod/validation/inspect.rs)
uses that compatibility policy. BAC and PACE have their own protocol policies.

| Capability | Implemented profile | Automated tests |
| --- | --- | --- |
| BAC | MRZ-derived keys and a 3DES protected channel | [BAC](crates/core/tests/bac/) |
| PACE Generic Mapping (GM) | DH and ECDH, with 3DES and AES suites | [Worked examples and suite matrix](crates/core/tests/pace/test_standards.rs) |
| PACE Integrated Mapping (IM) | DH and ECDH with selected standardised domains and 3DES/AES suites | [IM transcripts and boundaries](crates/core/tests/pace/test_integrated.rs) |
| PACE Chip Authentication Mapping (CAM) | ECDH/AES with mapping-key verification against issuer-authenticated security information | [CAM issuer and transcript checks](crates/core/tests/pace/test_cam.rs) |
| APDUs and secure messaging | Short and extended APDUs, 3DES/AES protection, authenticated responses and bounded file reads | [Card I/O](crates/core/tests/card_io/) · [Secure messaging](crates/core/tests/secure_messaging/) |
| Passive Authentication | Verifies the Document Security Object (SOD) signature in EF.SOD, checks digests against exact received data-group bytes, validates issuer certificate paths and applies revocation policy | [CMS](crates/core/tests/cms/) · [Truststore](crates/core/tests/test_truststore_loader_interop_tests.rs) |
| Active Authentication (AA) | RSA message recovery and ECDSA with verifier-issued challenge binding | [AA signatures, challenges and transport](crates/core/tests/active_authentication/) |
| Chip Authentication (CA) | Version 1, with DH/ECDH, authenticated DG14 keys and new-channel confirmation | [CA metadata, exchanges and verifier state](crates/core/tests/chip_authentication/) |
| Terminal Authentication (TA v1 / EAC v1) | Passport card-verifiable certificate chains, access rights and terminal challenge exchange | [TA certificates and protocol](crates/core/tests/terminal_authentication/) |

PACE accepts passwords derived from the MRZ or supplied as a Card Access Number
(CAN). PIN and PUK require the explicit BSI extended password policy. Access to
restricted biometrics through Terminal Authentication depends on document
support, authorised terminal credentials, effective access rights and the
deployment's authorisation policy.

The [data-group reference](DG_COMPLIANCE_CHECKLIST.md) lists supported LDS
files and data groups, including those recognised only in inventories.
Biometric validation covers record structure and supported profiles. Image
inspection covers encoded framing and headers. Pixel decoding and biometric
matching belong to the integrating application.

## Verification and privacy

Parsing, SOD signature validity, data-group integrity, issuer trust, revocation,
freshness and live-chip evidence are distinct outcomes. SOD digest checks use
the exact bytes received from the document. CMS revocation status is `Good`,
`Revoked` or `Unknown`. `Good` describes the revocation check alone. Certificate
validity and issuer trust are evaluated separately. Applications decide whether
to accept `Unknown` under their deployment policy.

For server verification, AA uses a verifier-issued, expiring, one-time
challenge. CA requires the verifier to retain private agreement state and
confirm the new protected channel over the supplied transport. Client-supplied
CA or PACE-CAM transcripts alone cannot establish live-chip evidence.

Designated sensitive buffers use zeroising owners. Selected keys and text use
secret wrappers with redacted diagnostics. Validation errors expose typed
reasons for programmatic handling. Erasure depends on owner cleanup, and copies
can remain in registers, native providers, operating-system buffers and crash
dumps. Applications own exported copies and control retention, logging,
telemetry, storage and access to passport evidence. See the
[memory model](SECURITY_MEMORY_MODEL.md) for ownership and erasure boundaries.

## Validation and conformance evidence

| Evidence | Execution or assessment status | Repository evidence |
| --- | --- | --- |
| Standards worked examples | Included in the Rust CI test suite | [BAC](crates/core/tests/bac/test_protocol.rs) · [PACE](crates/core/tests/pace/test_standards.rs) |
| Synthetic fixtures and malformed inputs | Included in the Rust CI test suite | [Test vectors](vectors/README.md) · [Synthetic LDS tests](crates/core/tests/test_synthetic_lds_vector_tests.rs) |
| Independently generated CMS fixtures | Python cryptography generates CMS fixtures for Rust verification tests covering RSA, ECDSA and revocation cases | [Fixture generator](vectors/cms/build_fixtures.py) · [Verification tests](crates/core/tests/cms/test_verification.rs) |
| Official conformance vectors | Optional local testing with a separately obtained specimen corpus | [BSI corpus](ATTRIBUTION.md#conformance-data) |
| Fuzz target builds | CI compiles targets for untrusted parsers and protocol states | [Fuzz targets](fuzz/) |
| Accredited conformance assessment | No public assessment cited | — |
| Independent security assessment | No public assessment cited | — |

The checks above provide implementation evidence for the cases exercised.
Formal standards certification and independent security assurance require
separate assessments. Integrators must qualify the documents, NFC devices,
platforms and cryptographic providers used in their deployment.

## Guides

| Guide | Purpose |
| --- | --- |
| [Chip protocols](docs/CHIP_PROTOCOLS.md) | Chip access, secure messaging and authentication profiles |
| [Passive Authentication](docs/PASSIVE_AUTHENTICATION.md) | SOD signatures, data-group integrity and issuer trust |
| [Server verification](SERVER-CHECKS.md) | Challenge binding, truststore inputs and credential-issuance boundaries |
| [Document formats](docs/LDS.md) | LDS files, data-group dispatch and preservation of received bytes |
| [Standards and profiles](STANDARDS.md) | ICAO Doc 9303 editions, related standards and implementation limits |
| [Security and memory model](SECURITY_MEMORY_MODEL.md) | Sensitive ownership, diagnostics and provider boundaries |
| [Protobuf contracts](contracts/README.md) | Application schemas, Buffa bindings and wire-compatibility checks |
| [Test vectors](vectors/README.md) and [conformance map](conformance/ICAO_BSI_CONTROL_MAPPING.md) | Fixture provenance, regeneration and implemented controls |
| [Release verification](docs/RELEASE_READINESS.md) | Dependency, platform and release qualification |

## Architecture

| Crate | Responsibility |
| --- | --- |
| `rmrtd` | Public facade with named re-exports and feature selection |
| `rmrtd-core` | Document schemas, parsing, protocol state and validation policy |
| `rmrtd-crypto` | ReallyMe crypto integration and optional OpenSSL host adapters |
| `rmrtd-types` | Protected domain values and typed errors |
| `rmrtd-cbor` | Deterministic CBOR and DAG-CBOR claim and artefact adapters |
| `rmrtd-proto` | Versioned application schemas and generated Rust messages |
| `rmrtd-proto-codec` | Request encoding, verified conversion and result mapping |

Protobuf defines application requests, results, truststore indexes and audit
records. Passport files, certificates and chip messages keep their standard
wire encodings. Claims and fingerprints use deterministic CBOR where the
digest contract requires it.

## Development

Install [cargo-nextest](https://nexte.st/docs/installation/pre-built-binaries/)
to run the test suite. See [release verification](docs/RELEASE_READINESS.md)
for the other release tools and checks.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo nextest run --workspace --all-features --locked
cargo test --workspace --all-features --doc --locked
```

The [CI workflow](.github/workflows/ci.yml) calls the [Rust workflow](.github/workflows/rust-ci.yml),
which pins the test tooling and runs the Rust checks. For schema changes, use
the [Protobuf contract checks](contracts/README.md#contract-tooling).

## Contributing

External contributors accept the ReallyMe Contributor License Agreement before
their contributions can be merged. The signature comment is public. The CLA
workflow also records the signer's GitHub login and account ID, comment ID and
timestamp, and repository and pull request identifiers on the public
`cla-signatures` branch. See the
[ReallyMe contribution guidelines](https://github.com/reallyme/.github/blob/main/CONTRIBUTING.md#contributor-license-agreement).

## Security

Report suspected vulnerabilities privately using
[GitHub private vulnerability reporting](https://github.com/reallyme/rmrtd/security/advisories/new).
See the [ReallyMe security policy](https://github.com/reallyme/.github/blob/main/SECURITY.md).

Include the affected crate, version or exact commit, potential impact and a
minimal synthetic reproduction. Exclude real identity documents, personal data,
credentials and private keys. Keep details private while maintainers investigate
and coordinate disclosure.

Consult the [releases](https://github.com/reallyme/rmrtd/releases) and
[security advisories](https://github.com/reallyme/rmrtd/security/advisories)
for versions containing security fixes.

## Licence

The project source code is licensed under either the [MIT License](LICENSE-MIT)
or the [Apache License, Version 2.0](LICENSE-APACHE), at your option.
Third-party materials retain their own licence terms and attribution notices.
See [Attribution](ATTRIBUTION.md) and [NOTICE](NOTICE).

Copyright © 2026 ReallyMe Technologies Limited.
