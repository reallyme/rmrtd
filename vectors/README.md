<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# Passport Validation Vectors

This directory contains conformance vectors used by tests.

- `positive/`: inputs expected to validate.
- `negative/`: malformed/tampered inputs expected to fail with typed errors.

Externally sourced fixtures and schemas retain their respective licence terms.
See [test data and schema notices](../ATTRIBUTION.md) and any notices supplied
with the fixtures.

Each new validator/hardening feature should add at least one vector to each side.
