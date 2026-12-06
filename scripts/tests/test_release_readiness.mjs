// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const repository = fileURLToPath(new URL("../../", import.meta.url));
const runner = resolve(
  process.env.RELEASE_READINESS_RUNNER ??
    join(repository, ".release-readiness/scripts/run-consumer-check.mjs"),
);
const environment = { ...process.env, CARGO_BUILD_JOBS: "2" };
// Synthetic repositories own their index and must not inherit the host's
// GitHub event or public-repository override.
for (const name of Object.keys(environment)) {
  if (name.startsWith("GIT_") || name.startsWith("GITHUB_")) delete environment[name];
}
delete environment.RELEASE_READINESS_PUBLIC_REPO;
const header = "SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited\n";
const rustHeader = `// ${header}// SPDX-License-Identifier: MIT OR Apache-2.0\n`;
const tomlHeader = `# ${header}# SPDX-License-Identifier: MIT OR Apache-2.0\n`;

function execute(directory, command, arguments_) {
  return spawnSync(command, arguments_, {
    cwd: directory,
    env: environment,
    encoding: "utf8",
    timeout: 30_000,
    maxBuffer: 1_048_576,
  });
}

function put(directory, name, contents) {
  const path = join(directory, name);
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, contents);
}

function replace(directory, name, before, after) {
  const path = join(directory, name);
  const original = readFileSync(path, "utf8");
  assert.ok(original.includes(before), "FIXTURE_REPLACEMENT_MUST_MATCH");
  writeFileSync(path, original.replace(before, after));
}

function withFixture(inspect) {
  const directory = mkdtempSync(join(tmpdir(), "rmrtd-release-policy-"));
  try {
    for (const name of [
      "LICENSE-APACHE",
      "LICENSE-MIT",
      "NOTICE",
      "Cargo.toml",
      "rust-toolchain.toml",
      ".gitignore",
      ".githooks/pre-commit",
      ".githooks/pre-push",
      ".github/documentation-policy.json",
      ".github/release-readiness.json",
      ".github/workflows/ci.yml",
      ".github/workflows/crates-package-preflight.yml",
      ".github/workflows/crates-release.yml",
      ".github/workflows/rust-ci.yml",
      ".github/workflows/release-readiness.yml",
      ".github/workflows/protobuf-ci.yml",
      ".github/workflows/repository-privacy.yml",
      "buf.yaml",
      "buf.gen.yaml",
      "conformance/issuance-v1.binpb",
      "conformance/rmrtd-contracts-v1.binpb",
      "conformance/rmrtd-records-v1.binpb",
      "conformance/rmrtd-android-v1.binpb",
      "crates/proto/descriptor/metadata.binpb",
      "crates/proto/proto/reallyme/rmrtd/metadata/v1/metadata.proto",
      "crates/proto/proto/reallyme/rmrtd/issuance/v1/issuance.proto",
      "crates/proto/proto/reallyme/rmrtd/claims/v1/claims.proto",
      "crates/proto/proto/reallyme/rmrtd/truststore/v1/truststore.proto",
      "crates/proto/proto/reallyme/rmrtd/scan/v1/scan.proto",
      "crates/proto/proto/reallyme/rmrtd/audit/v1/audit.proto",
      "crates/proto/proto/reallyme/rmrtd/codec/v1/codec.proto",
      "crates/proto/proto/reallyme/rmrtd/android/v1/android.proto",
      "crates/proto/src/generated/mod.rs",
      "scripts/check_protobuf_contract.sh",
      "scripts/add_generated_headers.py",
      "scripts/check_release_readiness.mjs",
      "scripts/check_release_dependencies.py",
      "scripts/requirements-fixtures.txt",
      "scripts/tests/test_release_readiness.mjs",
      "contracts/README.md",
      "conformance/ICAO_BSI_CONTROL_MAPPING.md",
      "deny.toml",
      "fuzz/deny.toml",
      "docs/RELEASE_READINESS.md",
    ]) {
      mkdirSync(dirname(join(directory, name)), { recursive: true });
      copyFileSync(join(repository, name), join(directory, name));
    }
    const documentation = JSON.parse(readFileSync(
      join(repository, ".github/documentation-policy.json"), "utf8",
    ));
    for (const { path } of documentation.documents) {
      mkdirSync(dirname(join(directory, path)), { recursive: true });
      copyFileSync(join(repository, path), join(directory, path));
    }
    for (const name of ["core", "types", "crypto", "cbor", "proto", "proto-codec", "rmrtd"]) {
      const packageName = name === "rmrtd" ? name : `rmrtd-${name}`;
      put(directory, `crates/${name}/Cargo.toml`, `${tomlHeader}
[package]
name = "${packageName}"
version = "0.1.0"
edition.workspace = true
rust-version.workspace = true
license.workspace = true
publish.workspace = true
include = ["/Cargo.toml", "/src/**/*.rs"]
[lints]
workspace = true
`);
      put(directory, `crates/${name}/src/lib.rs`, rustHeader);
    }
    assert.equal(execute(directory, "git", ["-c", "init.defaultBranch=main", "init", "--quiet"]).status, 0);
    assert.equal(execute(directory, "cargo", ["generate-lockfile", "--offline"]).status, 0);
    assert.equal(execute(directory, "git", ["add", "."]).status, 0);
    inspect(directory);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

function check(directory, arguments_ = ["--policy-only"]) {
  return execute(directory, process.execPath, [runner, ...arguments_]);
}

function rejectMutation(mutate, expected) {
  withFixture((directory) => {
    const baseline = check(directory);
    assert.equal(baseline.status, 0, baseline.stderr);
    mutate(directory);
    const result = check(directory);
    assert.equal(result.status, 1);
    assert.match(result.stderr, expected);
  });
}

test("protocol-engine fixture passes the pinned runner and reports the limited mode", () => {
  withFixture((directory) => {
    const result = check(directory);
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /RELEASE_READINESS_POLICY_VALID; published dependency gates not run/u);
    assert.doesNotMatch(result.stdout, /RELEASE_READINESS_VALID/u);
  });
});

test("default mode approves a complete fixture with no external development inputs", () => {
  withFixture((directory) => {
    const result = check(directory, []);
    assert.equal(result.status, 0);
    assert.match(result.stdout, /RELEASE_DEPENDENCIES_VALID 0/u);
    assert.match(result.stdout, /^RELEASE_READINESS_VALID$/mu);
    assert.doesNotMatch(result.stdout, /published dependency gates not run/u);
  });
});

for (const [name, contents, expected] of [
  ["wildcard export", "pub use crate::*;\n", /wildcard import or re-export/u],
  ["substantive facade", "pub fn parse() {}\n", /declaration-and-re-export-only/u],
]) {
  test(`rejects ${name}`, () => {
    rejectMutation(
      (directory) => put(directory, "crates/core/src/lib.rs", rustHeader + contents),
      expected,
    );
  });
}

for (const [name, contents, expected] of [
  ["string error", "enum ParseErrorReason { Invalid(String) }\n", /dynamic or string field/u],
  ["production panic", "fn parse() { panic!(\"invalid\"); }\n", /forbidden production panic/u],
  ["embedded tests", "#[cfg(test)] mod tests { #[test] fn parse() {} }\n", /separate test file/u],
  ["oversized source", "\n".repeat(501), /exceeding its hard limit/u],
]) {
  test(`rejects ${name}`, () => {
    rejectMutation((directory) => {
      put(directory, "crates/core/src/parse.rs", rustHeader + contents);
      assert.equal(execute(directory, "git", ["add", "."]).status, 0);
    }, expected);
  });
}

test("rejects mutable workflow actions", () => {
  rejectMutation((directory) => {
    const uses = readFileSync(join(directory, ".github/workflows/rust-ci.yml"), "utf8")
      .match(/actions\/checkout@[0-9a-f]{40}/u);
    assert.ok(uses, "FIXTURE_CHECKOUT_MUST_BE_PINNED");
    replace(directory, ".github/workflows/rust-ci.yml",
      uses[0], "actions/checkout@main");
  }, /not pinned to a full commit SHA/u);
});

test("rejects local actions outside the reusable CI workflows", () => {
  rejectMutation((directory) => {
    const workflow = ".github/workflows/rust-ci.yml";
    const uses = readFileSync(join(directory, workflow), "utf8")
      .match(/actions\/checkout@[0-9a-f]{40}/u);
    assert.ok(uses, "FIXTURE_CHECKOUT_MUST_BE_PINNED");
    replace(directory, workflow, uses[0], "./.github/actions/checkout");
  }, /local action \.\/\.github\/actions\/checkout is not allowed/u);
});

test("rejects changing a critical action repository while preserving its pin", () => {
  rejectMutation((directory) => {
    replace(directory, ".github/workflows/rust-ci.yml",
      "dtolnay/rust-toolchain@", "example/unreviewed-toolchain@");
  }, /must use dtolnay\/rust-toolchain pinned to a full commit SHA/u);
});

test("rejects broader workflow permissions", () => {
  rejectMutation((directory) => {
    replace(directory, ".github/workflows/rust-ci.yml", "contents: read", "contents: write");
  }, /permissions changed/u);
});

test("requires the Rust lane to finish all checks before recording its source", () => {
  rejectMutation((directory) => {
    replace(directory, ".github/workflows/rust-ci.yml",
      "needs: [ci, interop-drift-gate, stack-cleanup]", "needs: [ci, stack-cleanup]");
  }, /job verified dependency chain changed/u);
});

test("requires the protobuf compatibility and freshness check in CI", () => {
  rejectMutation((directory) => {
    replace(directory, ".github/workflows/protobuf-ci.yml",
      "bash scripts/check_protobuf_contract.sh", "bash scripts/other_check.sh");
  }, /Check protobuf contract/u);
});

test("local policy checks reject changes to the standard CI workflow", () => {
  rejectMutation((directory) => {
    replace(directory, ".github/workflows/ci.yml",
      "uses: ./.github/workflows/protobuf-ci.yml", "uses: ./.github/workflows/rust-ci.yml");
  }, /differs from the standard CI workflow/u);
});

test("requires the protobuf record compatibility baseline", () => {
  rejectMutation((directory) => {
    const baseline = "conformance/rmrtd-records-v1.binpb";
    rmSync(join(directory, baseline));
    assert.equal(execute(directory, "git", ["add", "-u", "--", baseline]).status, 0);
  }, /rmrtd-records-v1\.binpb/u);
});

test("rejects changing the runner revision even with a misleading comment", () => {
  rejectMutation((directory) => {
    replace(directory, ".github/workflows/release-readiness.yml",
      "ref: a7af720ced150139e99c8655d160c89c25ee6fdc",
      `ref: ${"1".repeat(40)} # ref: a7af720ced150139e99c8655d160c89c25ee6fdc`);
  }, /RELEASE_READINESS_RUNNER_CHECKOUT_CHANGED/u);
});

test("rejects missing SPDX ownership", () => {
  rejectMutation((directory) => {
    put(directory, "crates/core/src/lib.rs", "// SPDX-License-Identifier: MIT OR Apache-2.0\n");
  }, /missing the configured SPDX copyright/u);
});

test("rejects a single-license header on project source", () => {
  rejectMutation((directory) => {
    put(directory, "crates/core/src/lib.rs", rustHeader.replace("MIT OR Apache-2.0", "Apache-2.0"));
  }, /missing the configured SPDX license/u);
});

test("rejects a different copyright holder", () => {
  rejectMutation((directory) => {
    put(directory, "crates/core/src/lib.rs", rustHeader.replace("ReallyMe Technologies Limited", "Other Owner"));
  }, /missing the configured SPDX copyright/u);
});

test("requires the release crates to remain publishable", () => {
  rejectMutation((directory) => {
    replace(directory, "crates/core/Cargo.toml", "publish.workspace = true", "publish = false");
  }, /rmrtd-core must be publishable/u);
});

test("requires an explicit package include allowlist", () => {
  rejectMutation((directory) => {
    replace(directory, "crates/core/Cargo.toml", 'include = ["/Cargo.toml", "/src/**/*.rs"]\n', "");
  }, /publishable package must use an include allowlist/u);
});

test("requires a declared minimum Rust version for every release crate", () => {
  rejectMutation((directory) => {
    replace(directory, "crates/core/Cargo.toml", "rust-version.workspace = true\n", "");
  }, /rmrtd-core must declare rust-version/u);
});

test("requires CI to test each release crate at its declared minimum Rust version", () => {
  rejectMutation((directory) => {
    replace(directory, ".github/workflows/rust-ci.yml",
      "cargo +1.100.1 test --locked --package rmrtd-core --all-features",
      "cargo check --locked --package rmrtd-core --all-features");
  }, /Test rmrtd-core at MSRV run command changed/u);
});

test("unknown modes cannot silently bypass release gates", () => {
  withFixture((directory) => {
    const result = check(directory, ["--skip-dependencies"]);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /RELEASE_READINESS_ARGUMENT_INVALID/u);
  });
});

test("the shared runner rejects force-added private files before policy diagnostics", () => {
  withFixture((directory) => {
    put(directory, ".build/local-state", "private fixture\n");
    assert.equal(execute(directory, "git", ["add", "-f", ".build/local-state"]).status, 0);
    const result = check(directory);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /repository privacy policy failed/u);
    assert.doesNotMatch(result.stdout, /RELEASE_READINESS_POLICY_VALID/u);
  });
});

test("the shared runner requires declared purposes for additional public guides", () => {
  withFixture((directory) => {
    put(directory, "docs/ADDITIONAL_GUIDE.md", "# Supported behavior\n\nPublic guide fixture.\n");
    assert.equal(execute(directory, "git", ["add", "docs/ADDITIONAL_GUIDE.md"]).status, 0);
    const result = check(directory);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /PUBLIC_DOCUMENTATION_PURPOSE_REQUIRED/u);
    assert.doesNotMatch(result.stdout, /RELEASE_READINESS_POLICY_VALID/u);
  });
});

test("default mode preserves the published-source gate for local dependencies", () => {
  withFixture((directory) => {
    replace(directory, "Cargo.toml", 'exclude = ["fuzz"]',
      'exclude = ["fuzz", "vectors/development"]');
    put(directory, "vectors/development/Cargo.toml", `${tomlHeader}
[package]
name = "unpublished-development-input"
version = "0.1.0"
edition = "2024"
publish = false
`);
    put(directory, "vectors/development/src/lib.rs", rustHeader);
    const manifest = join(directory, "crates/crypto/Cargo.toml");
    writeFileSync(manifest, readFileSync(manifest, "utf8") +
      '\n[dependencies]\nunpublished-development-input = { version = "^0.1.0", path = "../../vectors/development" }\n');
    assert.equal(execute(directory, "cargo", ["generate-lockfile", "--offline"]).status, 0);
    assert.equal(execute(directory, "git", ["add", "."]).status, 0);
    const diagnostic = check(directory);
    assert.equal(diagnostic.status, 0, diagnostic.stderr);
    assert.match(diagnostic.stdout, /published dependency gates not run/u);
    const result = check(directory, []);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /RELEASE_DEVELOPMENT_DEPENDENCY/u);
    assert.doesNotMatch(result.stdout, /RELEASE_READINESS_VALID/u);
  });
});
