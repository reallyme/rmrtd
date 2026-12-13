<!-- SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Release verification

Use Node.js 26 and [release-readiness 0.9.18](https://github.com/reallyme/release-readiness/tree/edded9c6625f9fca72dd523fa900989e261f8a5d)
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

Use Cargo Deny 0.22.3 to check the product and fuzz dependency licenses.

```sh
cargo deny --locked --workspace --all-features --config deny.toml check licenses
cargo deny --manifest-path fuzz/Cargo.toml --locked --all-features --config fuzz/deny.toml check licenses
```

## Source releases and repository privacy

GitHub source releases and Cargo packages are separate distributions. The
seven workspace crates already have a `0.1.0` release on crates.io. Publishing
changed crate contents requires an unused version for every workspace crate.
Use the workspace manifest, intra-workspace dependency minimums, and both
lockfiles to verify that the candidate identifies the same release throughout.

Build the source archive from the reviewed Git tree. Keep local configuration,
trust material, specimen corpora, publisher schema inputs, and build output
outside the release.

Review the staged paths and run the index check before committing.

```sh
git diff --cached --name-only
python3 scripts/check_repository_privacy.py --index
```

Once the release candidate has a commit, check its history and inspect the
source archive intended for publication.

```sh
python3 scripts/check_repository_privacy.py --index --history HEAD
python3 scripts/check_repository_privacy.py --artifact /path/to/source.tar.gz
```

For byte-for-byte regeneration of the face, fingerprint and iris fixture
corpora, supply the publisher modules using the [schema input instructions](../ATTRIBUTION.md#iso39794-schemas).
Set `RMRTD_ISO39794_SCHEMA_DIR` when running the Python fixture tests to enable
the regeneration checks. The fixture hash and coverage checks run independently
of local schema availability.

## Crates.io release process

Check crates.io for the chosen version of each crate before package preflight.
The package preflight and release workflows are dispatched manually from `main`.
Ordinary CI verifies source changes without uploading crates.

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

1. Dispatch [Crates Package Preflight](../.github/workflows/crates-package-preflight.yml)
   with the release version and full source SHA of the current `main` tip.
   Preflight requires successful `Required CI` for that SHA, checks the
   locked dependencies, and verifies dependency ranges and privacy on all
   publishable crate archives.
2. After reviewing the successful preflight, dispatch [Crates.io Release](../.github/workflows/crates-release.yml)
   with the same inputs. The release job uses `CARGO_REGISTRY_TOKEN` and
   compares Cargo's repackaged archives with the reviewed bytes before uploading.
   It publishes `rmrtd-cbor`, `rmrtd-proto`, `rmrtd-types`, `rmrtd-crypto`,
   `rmrtd-core`, `rmrtd-proto-codec`, and `rmrtd` in that order.
3. `finalize_github` defaults to `true`. The final job creates the
   `rmrtd-v<version>` tag and GitHub release after all registry archives match
   the reviewed bytes. Set `finalize_github` to `false` for a crates.io-only
   release.
