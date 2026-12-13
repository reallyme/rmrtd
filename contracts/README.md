<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Protocol ownership and compatibility

RMRTD is a `protocol-engine`. Its release boundary includes ICAO passport data
parsing, validation policy, authentication state machines, and their exact wire
encodings. It owns BAC, PACE GM/IM/CAM, secure messaging, AA, CA and the supported
TA profile. It delegates generic encoding and cryptographic primitives to the
shared ReallyMe libraries.

| Package | Architectural role | Ownership |
| --- | --- | --- |
| `rmrtd` | `facade` | Named re-exports and consumer feature selection |
| `rmrtd-core` | `domain` | Passport schemas, protocol state and validation decisions |
| `rmrtd-types` | `domain` | Protected domain values and deterministic typed failures |
| `rmrtd-crypto` | `provider` | Shared crypto integration and optional host providers |
| `rmrtd-cbor` | `adapter` | Deterministic claim/artifact encoding over shared codec |
| `rmrtd-proto` | `proto` | Versioned application schemas and generated Buffa messages |
| `rmrtd-proto-codec` | `proto-codec` | Issuance request encoding, validated conversion and stable result mapping |

Applications own NFC transport, camera/UI lifecycle, deployment, and FFI adapters.

## Issuance contract

The [issuance v1 schema](../crates/proto/proto/reallyme/rmrtd/issuance/v1/issuance.proto)
defines the verifier request and result.
Changes follow the ReallyMe
[engineering philosophy](https://github.com/reallyme/.github/blob/main/ENGINEERING_PHILOSOPHY.md)
and [architecture standards](https://github.com/reallyme/.github/blob/main/ARCHITECTURE.md).

Request construction and encoding are portable. The `host-crypto` verifier
accepts binary protobuf and generated ProtoJSON requests and encodes the same
binary result for both. Consumers supply trust anchors, revocation evidence,
the verifier clock, and an issued challenge. The verifier requires a current
authenticated CRL. The application owns issuance authorization and challenge
persistence.

The verifier checks the claims digest, binds the photo digest to DG2, and
compares the submitted names, birth date, and document number with authenticated
passport data. The credential issuer validates additional assertions before
issuance.

Personal claims describe the travel document holder. Applications separately
bind those claims to a credential or attestation subject; a credential holder
may be a different entity. The v1 `subject_public_key` field carries the caller's
proposed credential key. It is separate from the passport's DG15 key, and passport
verification does not prove control of it or the document holder's presence.
Certificate `subject_name` and CVC Certificate Holder References retain their
certificate meanings, rather than naming application participants.

Build requests with `rmrtd_proto_codec::build_issuance_from_claims` using the
generated `ClaimInput` and `PassportEvidence` messages. The verifier borrows
the original data group, SOD, and CBOR bytes directly from guarded Buffa
messages. Generated ProtoJSON uses the v1 schema's field names, presence
rules, and byte encoding.

## Persisted records

The claims v1 schema owns `ClaimRecord`, its input and derived claims,
`FingerprintRecord`, and their CBOR keys. `build_proto_claims_record_at` returns
the guarded record and its deterministic CBOR projections. Their exact encoding,
including map key order, remains part of the digest contract. Received data
group bytes, SOD bytes and DER artifacts retain their original ICAO encodings.
[Claims v1 schema](../crates/proto/proto/reallyme/rmrtd/claims/v1/claims.proto)

The truststore v1 schema defines `index/truststore-v1.pb` and references to
certificate and CRL artifacts. CRL keys are SHA-256 hashes of the issuer Name's
original DER bytes. `load_icao_truststore` requires the v1 index and checks that
it includes every serial revoked by the referenced CRL.
[Truststore v1 schema](../crates/proto/proto/reallyme/rmrtd/truststore/v1/truststore.proto)

## Scan and read contracts

[Scan v1](../crates/proto/proto/reallyme/rmrtd/scan/v1/scan.proto) defines typed
verdicts for passive checks, authentication key presence, and Active
Authentication. [Android v1](../crates/proto/proto/reallyme/rmrtd/android/v1/android.proto)
defines protected read evidence and typed failures. The generated messages are
exported by `rmrtd-proto` and covered by v1 wire compatibility checks.

## Audit records

The [audit v1 schema](../crates/proto/proto/reallyme/rmrtd/audit/v1/audit.proto)
defines security events and their validation reasons. `create_audit_record`
returns the typed record for consumers. The diagnostic logger preserves the
existing event and error codes.

## Contract tooling

Run `bash scripts/export_protobuf_contracts.sh OUTPUT SCAN_RUST_GENERATOR`
to export scan and truststore bindings. Run
`bash scripts/export_android_protobuf_contracts.sh OUTPUT BUFFA_PLUGIN`
to export Android v1 bindings and interoperability fixtures. Each script checks
its required tool versions before writing output.

Before changing the schema, run `bash scripts/check_protobuf_contract.sh` with
Buf 1.76.0 and both ReallyMe Buffa 0.1.3 generators on `PATH`. The check runs
Buf lint and breaking checks against the reviewed v1 descriptors, verifies
the generated Rust output, and runs the request and validation tests.

Portable parsing and verification use the default feature graph. `host-crypto`
explicitly enables the documented OpenSSL host and truststore capabilities.
Consumers must select supported algorithms and deployment policy; a successful
parse does not establish signature validity, issuer trust, freshness, replay
protection, or holder presence.

Wire compatibility is governed by the selected ICAO/ISO/BSI profiles and retained
independent vectors. Changes to accepted input, canonical encodings, typed errors,
algorithm support, limits, and state transitions require explicit review and
positive and negative regressions. The workspace library crates are configured
for publication through Cargo.

See the [data-group checklist](../DG_COMPLIANCE_CHECKLIST.md),
[crypto and platform boundaries](../SECURITY_MEMORY_MODEL.md#crypto-and-platform-boundaries),
and [ICAO and BSI conformance guide](../conformance/ICAO_BSI_CONTROL_MAPPING.md).
