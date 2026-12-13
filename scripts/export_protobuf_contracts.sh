#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
set -euo pipefail

if [[ $# != 2 ]]; then
    printf '%s\n' 'Usage: export_protobuf_contracts.sh OUTPUT_DIRECTORY SCAN_RUST_GENERATOR' >&2
    exit 2
fi
if [[ $(protoc --version) != 'libprotoc 36.2' ]] ||
   [[ $(protoc-gen-swift --version) != 'protoc-gen-swift 1.39.0' ]] ||
   [[ $(protoc-gen-reallyme-buffa --version) != 'protoc-gen-reallyme-buffa 0.1.3' ]] ||
   [[ $("$2" --version) != 'protoc-gen-reallyme-buffa 0.1.0' ]]; then
    printf '%s\n' 'PROTOBUF_TOOL_VERSION_MISMATCH' >&2
    exit 1
fi

mkdir -p -- "$1"
target=$(cd -- "$1" && pwd)
scan_rust_generator=$(cd -- "$(dirname -- "$2")" && pwd)/$(basename -- "$2")
repository=$(cd -- "$(dirname -- "$0")/.." && pwd)
cd -- "$repository/crates/proto/proto"
scan=reallyme/rmrtd/scan/v1/scan.proto
truststore=reallyme/rmrtd/truststore/v1/truststore.proto
mkdir -p -- "$target/rust" "$target/ios" "$target/android" "$target/ios-rust" "$target/fixtures"
# Scan and truststore bindings carry verdicts and PKI metadata.
protoc -I. --reallyme-buffa_out="views=false,json=false,unknown_fields=false:$target/rust" \
    "$scan" "$truststore"
protoc -I. --swift_out="$target/ios" --swift_opt=FileNaming=DropPath "$scan"
protoc -I. --java_out="lite:$target/android" "$scan"
# Generate scan bindings for the supplied Rust runtime.
protoc -I. --plugin="protoc-gen-reallyme-buffa=$scan_rust_generator" \
    --reallyme-buffa_out="views=false,json=false,unknown_fields=false:$target/ios-rust" "$scan"
python3 "$repository/scripts/add_generated_headers.py" \
    "$target/rust" "$target/ios" "$target/android" "$target/ios-rust"
rustfmt --edition 2024 \
    "$target/rust/reallyme.rmrtd.scan.v1.scan.rs" \
    "$target/rust/reallyme.rmrtd.truststore.v1.truststore.rs" \
    "$target/ios-rust/reallyme.rmrtd.scan.v1.scan.rs"
cp -- "$repository/vectors/scan/scan-report-v1.pb" "$target/fixtures"
