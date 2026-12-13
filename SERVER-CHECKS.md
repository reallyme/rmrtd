<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Server integration boundaries

This document describes application integration policy. The Rust library supplies
parsing, verification, evidence and state contracts; deploying those contracts does
not establish an assurance level or certification.

## Responsibilities

The mobile application owns NFC transport and platform lifecycle. It collects exact
received document bytes and protocol evidence through the pure core's injected
transport interfaces. Local parsing and verification support preflight decisions;
the verifier applies its own trust, freshness and issuance policy.

The verifier service owns challenge generation, expiry, session binding and atomic
one-time consumption. It injects secure randomness, a clock, trusted anchors,
revocation decisions and persistence. It validates the received evidence rather
than trusting an application-reported authentication result.

Credential issuance, duplicate-document controls, cross-service assertions and HSM
orchestration belong to the integrating services. Their policy and authorization
must be enforced independently of successful passport parsing or signature checks.

## Evidence validation

- Parse the received LDS data under the selected profile. Preserve exact DG bytes
  for SOD digest checks; normalized encodings do not replace received evidence.
- Verify the CMS/SOD signature and the document-signer trust path, then compare the
  supplied DGs with their signed digests. Missing evidence and mismatches remain
  explicit decisions under the verifier's required-DG policy.
- Apply certificate, algorithm, revocation and freshness policy separately from
  mathematical signature verification. See [passive authentication](docs/PASSIVE_AUTHENTICATION.md).
- Bind AA evidence to the verifier's expiring, one-time challenge. See
  [active authentication](docs/CHIP_PROTOCOLS.md).
- For CA, authenticate the DG14 key and use the consuming `PendingCaChallenge::verify`
  API with verifier-held agreement state and an APDU transport. Issuance request
  validation rejects client-submitted `ca_proof` and uses a verifier-bound DG15
  challenge for high-assurance issuance. See [chip authentication](docs/CHIP_PROTOCOLS.md).
- Enforce transaction authorization and any required holder checks in the service.
  A valid document or chip exchange does not establish the live holder's identity.

## Trust material

Host truststore ingestion is an explicit `host-crypto` capability. Its operational
artifact set contains `masterList.pem`, DSCs under `dsc/by_ski`, CRLs under
`crl/by_issuer`, and typed indexes for signer lookup and revoked serials. Deployment
must authenticate updates and select its trust anchors and freshness policy.
The repository's certificate samples are not a deployment trust policy.

Host issuance requires SHA-2 for the SOD signature and data group hashes, plus
a current authenticated direct CRL signed by the verified DSC issuer. Use the
`csca_trust_store` returned by `load_icao_truststore`, or provision a PEM bundle
containing both CSCA certificates and the CRLs. Default-master-list helpers
require an absolute path in `PASSPORT_CSCA_MASTER_LIST_PATH`. The boolean
revocation helpers return an error when revocation status cannot be established.
CRLs signed by a different key during CSCA rollover require a separate verifier
policy that establishes the new key's authority for the older certificates.

Portable verification uses injected provider and trust contracts. Mobile clients
need not ingest the full server truststore artifact set. Ownership and destruction
limits are documented in [the memory model](SECURITY_MEMORY_MODEL.md).

## Deployment checks

Run the [release checks](docs/RELEASE_READINESS.md) against the compiler, target,
dependency graph, and optimization profile used by the deployed verifier.
Platform integrations own their hardware transport and lifecycle.
