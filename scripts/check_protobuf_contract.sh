#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
set -euo pipefail

cd -- "$(dirname -- "$0")/.."
expected_buf=1.75.0
expected_buffa=0.1.3
if [[ $(buf --version) != "$expected_buf" ]] ||
   [[ $(protoc-gen-reallyme-buffa --version) != "protoc-gen-reallyme-buffa $expected_buffa" ]] ||
   [[ $(protoc-gen-reallyme-buffa-packaging --version) != "protoc-gen-reallyme-buffa-packaging $expected_buffa" ]]; then
    printf '%s\n' 'PROTOBUF_TOOL_VERSION_MISMATCH' >&2
    exit 1
fi

buf lint
buf breaking --against conformance/issuance-v1.binpb
buf breaking --against conformance/rmrtd-contracts-v1.binpb
buf breaking --against conformance/rmrtd-records-v1.binpb
buf breaking --against conformance/rmrtd-android-v1.binpb

# Isolate generation so stale files fail the check and the checkout remains intact.
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
buf generate --output "$scratch"
generated=crates/proto/src/generated
python3 scripts/add_generated_headers.py "$scratch/$generated"
rustfmt --edition 2024 "$scratch/$generated/mod.rs"
diff -rq "$generated" "$scratch/$generated"

# The build-time JSON serializer for document metadata consumes this
# descriptor. Verify that it describes the same schema checked by Buf.
buf build --path crates/proto/proto/reallyme/rmrtd/metadata/v1/metadata.proto \
    --as-file-descriptor-set --exclude-source-info --output "$scratch/metadata.binpb"
cmp crates/proto/descriptor/metadata.binpb "$scratch/metadata.binpb"

index=crates/core/tests/fixtures/synthetic_truststore/current/index/truststore-v1
buf convert . --type reallyme.rmrtd.truststore.v1.TruststoreIndex \
    --from "$index.txtpb" --to "$scratch/truststore.binpb"
cmp "$index.pb" "$scratch/truststore.binpb"

cargo nextest run --locked -p rmrtd-core -p rmrtd-proto-codec -p rmrtd-types --all-features \
    --test passport_validator_tests --test test_issuance_wire --test test_claim_contract \
    --test truststore_loader_interop_tests --test test_scan_contract --test logging_tests \
    --test test_metadata_contract --test test_proto_ownership --test test_android_contract \
    --test-threads 4

# Exercise the host loader with its normal feature set.
cargo nextest run --locked -p rmrtd-proto-codec --features host-crypto \
    --test test_persistence_contract --test-threads 4
