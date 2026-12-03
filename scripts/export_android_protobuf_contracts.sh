#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
set -euo pipefail

if [[ $# != 2 ]]; then
    printf '%s\n' 'Usage: export_android_protobuf_contracts.sh OUTPUT_DIRECTORY BUFFA_PLUGIN' >&2
    exit 2
fi
if [[ $(protoc --version) != 'libprotoc 36.2' ]]; then
    printf '%s\n' 'ANDROID_PROTOBUF_TOOL_VERSION_MISMATCH' >&2
    exit 1
fi
case $("$2" --version) in
    'protoc-gen-reallyme-buffa 0.1.2'|'protoc-gen-reallyme-buffa 0.1.3') ;;
    *)
        printf '%s\n' 'ANDROID_PROTOBUF_TOOL_VERSION_MISMATCH' >&2
        exit 1
        ;;
esac

mkdir -p -- "$1"
target=$(cd -- "$1" && pwd)
plugin=$(cd -- "$(dirname -- "$2")" && pwd)/$(basename -- "$2")
repository=$(cd -- "$(dirname -- "$0")/.." && pwd)
cd -- "$repository/crates/proto/proto"
scan=reallyme/rmrtd/scan/v1/scan.proto
android=reallyme/rmrtd/android/v1/android.proto
mkdir -p -- "$target/rust" "$target/android" "$target/fixtures"

protoc -I. --java_out="lite:$target/android" "$scan" "$android"
protoc -I. --plugin="protoc-gen-reallyme-buffa=$plugin" \
    --reallyme-buffa_out="views=false,json=false,unknown_fields=false,zeroize=true:$target/rust" "$scan"
protoc -I. --plugin="protoc-gen-reallyme-buffa=$plugin" \
    --reallyme-buffa_out="$target/rust" \
    --reallyme-buffa_opt='views=false,json=false,unknown_fields=false,zeroize=true,skip_debug=.reallyme.rmrtd.android.v1.PassportReadEvidence' \
    --reallyme-buffa_opt='bytes_type_custom_in=.reallyme.rmrtd.android.v1=::codec_proto::guarded::SecretBytes' \
    --reallyme-buffa_opt='extern_path=.reallyme.rmrtd.scan.v1=crate::scan_contract' \
    "$android"
python3 "$repository/scripts/add_generated_headers.py" "$target/rust" "$target/android"
rustfmt --edition 2024 "$target/rust/reallyme.rmrtd.scan.v1.scan.rs" \
    "$target/rust/reallyme.rmrtd.android.v1.android.rs"
cp -- "$repository/vectors/scan/scan-report-v1.pb" "$repository/vectors/scan/android-evidence-v1.pb" \
    "$repository/vectors/scan/android-failure-v1.pb" "$target/fixtures"
