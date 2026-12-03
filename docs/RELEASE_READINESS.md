<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Release verification

Use Node.js 26 and the [release checker](https://github.com/reallyme/release-readiness/tree/6586332b039ac6ca9723bc09bfc3003359132a6f)
pinned in CI. With that revision checked out at `.release-readiness`, run the
following checks from the repository root.

```sh
node --test scripts/tests/test_release_readiness.mjs
node .release-readiness/scripts/run-consumer-check.mjs --policy-only
node .release-readiness/scripts/run-consumer-check.mjs
```

The checker uses Git-tracked inputs. Use a disposable review checkout to check
new files before committing. The full check verifies the locked dependencies,
published versions, and stack-cleanup qualification. The `--policy-only` command
checks source and configuration rules.

On public ReallyMe repositories, `Required CI` checks the release policy, Rust
code, Protobuf contracts, and repository privacy on the candidate commit.
Configure the GitHub ruleset for the public default branch to require
`Required CI` and `CLAAssistant`. To check the public GitHub configuration
locally, run the pinned checker with
`RELEASE_READINESS_PUBLIC_REPO=true` and `--policy-only`.

Stack-cleanup qualification applies to the compiler, features, target, and
optimization profile it tests. Downstream consumers using a different build
configuration must qualify that configuration separately. See the
[memory model](../SECURITY_MEMORY_MODEL.md#crypto-and-platform-boundaries) for
the cleanup boundary.

Use Cargo Deny 0.20.2 to check the product and fuzz dependency licenses.

```sh
cargo deny --locked --workspace --all-features --config deny.toml check licenses
cargo deny --manifest-path fuzz/Cargo.toml --locked --all-features --config fuzz/deny.toml check licenses
```

## Crates.io release process

Publication is deferred. The crate manifests identify the packages eligible
for crates.io. CI verifies source changes without uploading packages.

Inspect the package contents from a clean candidate checkout. This command
creates the archives locally and checks their contents against the repository
privacy policy. It skips Cargo's extracted-package build, which must be
verified separately before publication.

```sh
(
  set -eu
  package_dir=$(mktemp -d)
  trap 'rm -rf "$package_dir"' EXIT
  cargo package --workspace --all-features --locked --no-verify --target-dir "$package_dir"
  for archive in "$package_dir"/package/*.crate; do
    python3 scripts/check_repository_privacy.py --index --artifact "$archive"
  done
)
```

Follow the [ReallyMe COSE release process](https://github.com/reallyme/cose#development-checks)
when publication is approved.

1. Use a candidate commit with successful required CI. Run package preflight
   for that source SHA and release version. Verify that each extracted crate
   builds and archive the exact `.crate` files after the privacy check.
2. Authorise publication separately and upload the exact archives from the
   reviewed preflight. Publish `rmrtd-cbor`, `rmrtd-proto`, `rmrtd-types`,
   `rmrtd-crypto`, `rmrtd-core`, and `rmrtd-proto-codec` in that order. Wait
   for each dependency to appear in the registry index before uploading a
   package that depends on it.
3. Verify all six registry versions before tagging the candidate commit and
   creating the corresponding GitHub release.
