<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Security memory model

This model covers the Rust workspace crates. Foreign callers, native providers,
and deployment adapters have separate ownership obligations. Memory erasure does
not establish document authenticity, holder presence, or certificate trust.

## Sensitive owners

| Data | Owner and destruction |
| --- | --- |
| Identity and MRZ text | `secrecy::SecretString`; parsed projections retain independent protected owners |
| Additional details and embedded document images | Private validated records, protected UTF-8/date/list owners and explicitly unverified zeroizing image evidence; normalized encoding stays separate from received hash bytes |
| MRZ issuer/nationality, sex and resolved dates | Zeroizing typed owners with redacted diagnostics; explicit wire/calendar exports transfer lifetime responsibility |
| Fixed session keys, nonces, MRZ dates | `FixedSecret<N>` wraps a heap-backed `secrecy::SecretBox<[u8; N]>` |
| DG bytes, recovered plaintext, hashes and protocol outputs | Shared `SensitiveBytes` or `Zeroizing<Vec<u8>>` |
| Claims, requests, biometric descriptions and validation reports | Explicit `ZeroizeOnDrop` implementations, or composition of independently zeroizing fields |
| DAG-CBOR values | Shared codec owners erase owned payloads and redact diagnostics |
| AES-GCM key and entropy staging | Shared crypto primitive owners and zeroizing local staging |
| Certificate summaries and CSCA collections | Zeroizing owners with redacted diagnostics |
| Foundation scalar views and record lists | Bounded borrowed DER views, protected encoder results and independently zeroizing ordered subrecords |
| Complete encoded images and declared dimensions | Zeroizing owners, exact declared payload lengths and protected exports |

Protected clones create a new independent owner with the same erasure contract.
Borrowed views avoid copies where possible. Explicit exports such as `to_vec`,
serialization, and certificate item maps transfer erasure responsibility to the
caller. Callers must immediately protect sensitive exported buffers and avoid
logging them. Classification enums contain no identity bytes; their `Copy` and
`Debug` implementations do not expose payloads.

`SensitiveBytes` comparisons and DG hash checks use the shared constant-time
primitive. Fixed secret comparisons do not short-circuit on contents. Lengths and
public algorithm identifiers are not hidden. Erasure on drop covers successful
returns and early error exits; explicit `clear` remains useful for long-lived owners.

## Error and diagnostic boundary

Validation errors use domain enums and fixed-size context. They own no heap data.
Algorithm identifiers in diagnostics have a bounded stack representation; this
representation bound is a diagnostic policy rather than a protocol OID limit.
Errors exclude identity text, raw hashes, challenge/session identifiers, paths,
keys, native error strings, and raw dependency messages. Paths have a fixed redacted
representation. Permanent tests check the no-heap-owner invariant and redaction.

Sensitive model diagnostics redact payloads. Audit logging accepts typed events
and an independent random correlation identifier. It must never receive MRZ,
claim maps, evidence bytes, private keys, or app session identifiers as log fields.

## Local resource policies

These are repository hardening limits, not assertions about maximum sizes in ICAO
or ISO standards. Each file profile can impose a smaller bound.

| Boundary | Limit |
| --- | --- |
| Shared TLV input and encoding | 16 MiB |
| Global structural traversal | Depth 32, 4,096 nodes, 64 children per container |
| General LDS operational nesting | 12 |
| SOD/CMS operational nesting | 16 |
| EF.SOD | 32 KiB |
| Face/signature image payload | 128 KiB |
| Claims CBOR | 256 KiB, depth 12, 64 entries per container |
| DAG-CBOR facade | 1 MiB, depth 64, 65,536 nodes |
| Foundation signed scalar contents | 512 bytes; checked i32/i64 conversion |
| Foundation ordered owned records | 64 elements |
| ASN.1 textual dump | 1 MiB, 4,096 lines, depth 32 |
| Server truststore artifact ingestion | 64 MiB before allocation |
| Single entropy request | 1 MiB |
| SecurityInfos set / individual entry | 16 KiB / 8 KiB, 64 received entries |
| Domain AlgorithmIdentifier / opaque directory bytes | 4 KiB each |

TLV parsing consumes the declared envelope exactly and uses checked arithmetic.
The LDS cursor owns one protected raw allocation and borrows its body through
validated offsets. Failed reads preserve cursor position. The common truststore
DER envelope check precedes native/provider fallback, preventing acceptance of a
valid certificate prefix with trailing objects.

Displayed images own bounded zeroizing payloads and exact received DG bytes.
Validated group metadata is private; protected clones retain the same erasure
contract. Parsing never promotes image bytes into decoded or authenticated
biometrics. Explicit framing/header inspection borrows the input, allocates no
pixel buffers and returns protected, redacted metadata. Rendering and entropy
decoding require a separate bounded decoder. The supported profile and budgets
are documented in [displayed images](docs/DISPLAYED_IMAGES.md).

Biometric containers offer borrowed views and private zeroizing owners. The complete
header/count/format/wrapper structure and aggregate byte budgets are validated
before copying evidence or invoking a record decoder. Decoders receive bounded
slices, must report exact consumption and return erasing owners; any later failure
clears earlier outputs. Normalized encoding remains separate from received hash
input. SMT contents require a separate authenticated processing capability and
are rejected as unsupported evidence. [biometric containers](docs/BIOMETRIC_CONTAINERS.md) defines this boundary;
container parsing does not establish biometric-record validity or authenticity.

The [SecurityInfos parser](docs/SECURITY_INFOS.md) retains complete received
SecurityInfos in protected owners and borrowed views. Canonical SET encoding is
separate from received hash input; unknown entries remain explicit. Legacy
metadata identifiers now use fixed-size integers, and recognized malformed entries
reject their container. Rust-owned metadata, raw directory bytes, clones and
encoding outputs erase on drop and diagnostics redact values.

Domain and public-key mathematics live behind a trusted `DomainValidator`
capability. The supplied host adapter compares explicit parameters against known
groups before checking public-key membership. It does not generate private keys
or consume entropy. Native public-key validation allocations follow the existing
provider lifecycle; Rust-side input erasure does not clear foreign internal copies.
Metadata
parsing, caller algorithm policy, resolved references and authenticated file
provenance are separate checks.

The [legacy DG2 face record profile](docs/DG2.md) provides exact bounded FAC
views and protected owners for every image and landmark. Fixed-size metadata,
clones and explicit encoding outputs retain erasing ownership. DG2 keeps all
legacy face records behind read-only accessors; erasing the aggregate clears its
complete records and summary. Local limits are 1 MiB per FAC record, 16 images,
1,024 landmarks per image and 128 KiB per encoded image. Encoded identification
and explicit framing/header inspection remain separate from pixel decoding,
photographic assessment, matching and holder authentication.

Server file ingestion checks regular-file metadata, allocates one protected buffer,
reads the expected bytes, and rejects length changes during the read. This bounds
allocation and avoids growing a sensitive staging allocation. It is not an atomic
filesystem snapshot or a publisher-authenticity mechanism.

## Crypto and platform boundaries

The workspace uses published ReallyMe codec and crypto leaf crates for deterministic
CBOR/CID handling, constant-time comparisons, OS entropy, and photo AES-256-GCM.
The entropy API also accepts an injected `SecureRandom` implementation and erases
partially filled output on failure. AEAD callers retain responsibility for unique
nonces per key and binding the correct associated data.

OpenSSL remains an existing dependency of certificate, signature, and key-agreement
adapters. Its foreign allocations and internal copies follow the provider's own
lifecycle. Host tests cover the configured host providers. On-device providers and
FFI require platform validation. Truststore DSC/CRL ingestion is a server concern.
Pure parsing APIs operate on caller-supplied bytes.

PACE passwords, password-derived keys, mapping/ephemeral scalars, complete mapping
points, agreement output and session keys have distinct protected owners. Consuming
states erase their material on success and failure. Key buffers establish their
final boxed allocation before copying private bytes, so shrinking a vector cannot
release an uncleared secret allocation. Shared group arithmetic owns private field
operations and guarded working storage. The pinned Crypto release supplements
owner cleanup with bounded retired-stack cleanup for affected field operations.
Live caller frames, heap copies, and process-abort state remain outside that
cleanup boundary. Coverage depends on the compiler, target, selected features,
and optimization profile. Qualify the deployed build under the
[release checks](docs/RELEASE_READINESS.md).

The transport driver owns any prior secure channel throughout PACE, including the
last protected response. Failure destroys that channel; successful mutual tokens
allow installation of fresh keys and SSC zero. Pending CAM data grants no chip
trust until the complete mapping-point equation is checked against separately
issuer-authenticated CardSecurity. Public metadata, unverified CAR hints, local
session completion, issuer authentication and holder/freshness claims remain distinct.

## Limits of erasure

The Rust owners use ordinary allocations. Deployments requiring guard pages,
memory locking, or swap controls must supply those separately.

Rust-side zeroization cannot erase caller-owned input, copies retained by a managed
runtime, serializer output, native provider internals, OS snapshots, swap, crash
reports, or persisted artifacts. Avoid retaining evidence after a session; explicitly
clear long-lived owners, restrict diagnostics, and apply encryption and retention
policy at persistence boundaries. Zeroizing a public key does not prevent key
substitution: signature checks, authenticated DG hashes, trust policy, and challenge
binding provide those security properties.

The test suite includes ownership and redaction regressions,
malicious parser inputs, provider interoperability, and secure messaging failures.
