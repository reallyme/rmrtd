#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

const coreUrl = process.env.RELEASE_READINESS_CORE_URL;
if (typeof coreUrl !== "string" || coreUrl.length === 0) {
  console.error("RELEASE_READINESS_PINNED_RUNNER_REQUIRED");
  process.exit(1);
}

const shared = await import(coreUrl);
const context = shared.createReleaseReadinessContext({
  scriptUrl: import.meta.url,
  requireTrackedFiles: true,
});
const arguments_ = process.argv.slice(2);
if (
  arguments_.length > 1 ||
  (arguments_.length === 1 && arguments_[0] !== "--policy-only")
) {
  context.fail("RELEASE_READINESS_ARGUMENT_INVALID");
}
const policyOnly = arguments_[0] === "--policy-only";

context.assertReallyMeReleasePackagePolicy({ version: "0.9.13" });
for (const path of [
  "LICENSE-APACHE",
  "LICENSE-MIT",
  "NOTICE",
  "contracts/README.md",
  "conformance/ICAO_BSI_CONTROL_MAPPING.md",
  "deny.toml",
  "fuzz/deny.toml",
  "docs/RELEASE_READINESS.md",
  "scripts/requirements-fixtures.txt",
  "buf.yaml",
  "buf.gen.yaml",
  "conformance/issuance-v1.binpb",
  "conformance/rmrtd-contracts-v1.binpb",
  "conformance/rmrtd-records-v1.binpb",
  "conformance/rmrtd-android-v1.binpb",
  "crates/proto/descriptor/metadata.binpb",
  "crates/proto/proto/reallyme/rmrtd/metadata/v1/metadata.proto",
  "scripts/check_protobuf_contract.sh",
  "scripts/add_generated_headers.py",
]) {
  context.requireTracked(path);
}
context.assertRepositoryShapePolicy({
  archetype: "protocol-engine",
  requiredLanes: ["crates", "contracts", "conformance", "docs", "scripts", ".github"],
  optionalLanes: ["vectors", "fuzz"],
  exceptions: [{ path: ".githooks", reason: "build-tool" }],
  crates: [
    { path: "crates/core", role: "domain" },
    { path: "crates/types", role: "domain" },
    { path: "crates/crypto", role: "provider" },
    { path: "crates/cbor", role: "adapter" },
    { path: "crates/proto", role: "proto" },
    { path: "crates/proto-codec", role: "proto-codec" },
  ],
  subLanes: {},
  forbiddenPaths: [],
  requireReleaseReadiness: true,
});
context.assertCargoWorkspacePolicy({
  requireWorkspaceLints: true,
  requirePublishInclude: true,
  validatePublishablePathDependencies: true,
});
context.assertCargoMetadataPolicy({
  metadataArgs: ["metadata", "--format-version", "1", "--no-deps", "--locked"],
  packages: ["rmrtd-core", "rmrtd-types", "rmrtd-crypto", "rmrtd-cbor", "rmrtd-proto", "rmrtd-proto-codec"].map(
    (name) => ({ name, publish: "public" }),
  ),
});
context.assertRustSourcePolicy({
  roots: ["."],
  generatedPrefixes: ["crates/proto/src/generated"],
  baselinePath: null,
  productionTargetLines: 500,
  productionHardLines: 500,
  testTargetLines: 800,
  testHardLines: 800,
  // Explicit exports alone exceed 100 lines; the syntax restriction still
  // forbids implementations in every crate and module facade.
  moduleHardLines: 500,
});
context.assertSpdxHeaders({
  copyright: "SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited",
  license: "SPDX-License-Identifier: MIT OR Apache-2.0",
});
const ciWorkflows = {
  policy: ".github/workflows/release-readiness.yml",
  code: ".github/workflows/rust-ci.yml",
  proto: ".github/workflows/protobuf-ci.yml",
  security: ".github/workflows/repository-privacy.yml",
};
// Reusable workflows run from the same commit as their caller. Continue to
// require an immutable SHA for external actions and reject other local actions.
context.assertWorkflowActionsPinned({
  allowLocalActions: false,
  allowedNonShaUses: Object.values(ciWorkflows).map((path) => `./${path}`),
});
context.assertNodeWorkflowJobsPinNode({ nodeVersion: "26" });

if (process.env.RELEASE_READINESS_STANDARD_CI_PATHS === "{}") {
  // The runner supplies coverage for reusable workflows in public repositories.
  // Check the private and fork caller before supplying its equivalent coverage.
  const caller = ".github/workflows/private-ci.yml";
  context.requireTracked(caller);
  context.assertWorkflowPermissionsPolicy({ path: caller, workflow: { contents: "read" }, jobs: {} });
  const workflow = context.readPublicWorkflow(caller);
  const triggers = workflow.block(workflow.fields.get("on"), 2);
  for (const event of ["push", "pull_request"]) {
    const fields = workflow.block(triggers.get(event), 4);
    if (fields.size !== 1 || workflow.value(fields.get("branches")) !== "[main, master]") {
      context.fail(`RELEASE_READINESS_PRIVATE_CI_COVERAGE_CHANGED: ${event}`);
    }
  }
  const expectedGuard = [
    "github.repository_owner != 'reallyme' ||",
    "      toJSON(github.event.repository.private) != 'false' ||",
    "      (github.event.repository.visibility != null && github.event.repository.visibility != 'public')",
  ].join("\n");
  for (const [lane, path] of Object.entries(ciWorkflows)) {
    const job = workflow.jobs.get(lane);
    const guard = job?.get("if");
    if (
      job?.size !== 2 || workflow.value(job.get("uses")) !== `./${path}` ||
      guard?.value !== ">-" || workflow.lines.slice(guard.index + 1, guard.end).join("\n").trim() !== expectedGuard
    ) {
      context.fail(`RELEASE_READINESS_PRIVATE_CI_COVERAGE_CHANGED: ${lane}`);
    }
  }
  process.env.RELEASE_READINESS_STANDARD_CI_PATHS = JSON.stringify(Object.fromEntries(
    Object.values(ciWorkflows).map((path) => [path, []]),
  ));
}

const protobufWorkflow = ciWorkflows.proto;
// The frozen JSON vocabulary has historical mixed-case enum names and zero
// values. Buf, descriptor freshness and the golden contract tests check that
// schema; the shared canonical-enum naming rule applies to new contracts here.
const protobufSchemas = ["issuance", "claims", "truststore", "scan", "audit", "codec", "android"].map(
  (contract) => `crates/proto/proto/reallyme/rmrtd/${contract}/v1/${contract}.proto`,
);
const protobufVerification = {
  workflow: protobufWorkflow,
  job: "protobuf",
  step: "Check protobuf contract",
  run: "bash scripts/check_protobuf_contract.sh",
};
context.assertWorkflowPermissionsPolicy({
  path: protobufWorkflow,
  workflow: { contents: "read" },
  jobs: {},
});
context.assertWorkflowPolicy({
  path: protobufWorkflow,
  jobs: { protobuf: {} },
  runSteps: [{
    job: protobufVerification.job,
    name: protobufVerification.step,
    run: protobufVerification.run,
  }],
});
context.assertProtobufFirstPolicy({
  schemaPaths: protobufSchemas,
  verification: protobufVerification,
});

const workflow = ciWorkflows.code;
context.assertRustReleasePolicy({
  release: { workflow, job: "ci", step: "Test on the release toolchain" },
  dependencyReview: { workflow, job: "ci", step: "Check locked dependencies" },
  msrv: ["core", "types", "crypto", "cbor", "proto", "proto-codec"].map((crate) => ({
    package: `rmrtd-${crate}`,
    workflow,
    job: "ci",
    step: `Test rmrtd-${crate} at MSRV`,
  })),
});
context.assertWorkflowPermissionsPolicy({
  path: workflow,
  workflow: { contents: "read" },
  jobs: {},
});
context.assertWorkflowPolicy({
  path: workflow,
  jobs: {
    ci: {},
    "interop-drift-gate": {},
    "stack-cleanup": {},
    verified: { needs: ["ci", "interop-drift-gate", "stack-cleanup"] },
  },
  runSteps: [
    { job: "stack-cleanup", name: "Qualify consumer graph and release profile", run: "python3 scripts/check_release_dependencies.py" },
    { job: "ci", name: "Check formatting", run: "cargo fmt --all --check" },
    {
      job: "ci",
      name: "Install fixture dependencies",
      run: "python -m pip install --require-hashes --only-binary=:all: -r scripts/requirements-fixtures.txt",
    },
    {
      job: "ci",
      name: "Validate product tooling",
      run: "python3 -m unittest discover -s scripts/tests",
    },
    {
      job: "ci",
      name: "Check locked dependencies",
      run: "cargo +1.100.1 deny --locked --workspace --all-features --config deny.toml check advisories licenses sources",
    },
    {
      job: "ci",
      name: "Check fuzz dependency licenses",
      run: "cargo +1.100.1 deny --manifest-path fuzz/Cargo.toml --locked --all-features --config fuzz/deny.toml check licenses",
    },
    {
      job: "ci",
      name: "Verify published dependency sources",
      run: "python3 scripts/check_release_dependencies.py",
    },
    {
      job: "ci",
      name: "Check production dependencies",
      run: "cargo install cargo-audit --version 0.22.2 --locked\ncargo audit --deny warnings\ncargo audit --deny warnings --file fuzz/Cargo.lock",
    },
    {
      job: "ci",
      name: "Check warnings and fuzz targets",
      run: "RUSTFLAGS=-Dwarnings cargo check --workspace --all-features --locked\ncargo check --manifest-path fuzz/Cargo.toml --bins --locked",
    },
    {
      job: "ci",
      name: "Verify portable crypto boundary",
      run: "python3 scripts/check_crypto_boundary.py\ncargo check -p rmrtd-core --no-default-features --locked\ncargo nextest run -p rmrtd-core --no-default-features --locked --test-threads 4\ncargo nextest run -p rmrtd-crypto --no-default-features --locked --test-threads 4",
    },
    {
      job: "ci",
      name: "Lint (clippy)",
      run: "cargo clippy --workspace --all-targets --all-features --locked -- -D warnings",
    },
    {
      job: "ci",
      name: "Run tests",
      run: "cargo nextest run --workspace --all-features --locked --test-threads 4",
    },
    {
      job: "ci",
      name: "Run documentation and compile-fail tests",
      run: "cargo test --workspace --all-features --doc --locked",
    },
    {
      job: "interop-drift-gate",
      name: "Truststore loader contract tests",
      run: "cargo nextest run -p rmrtd-core --features host-crypto --test truststore_loader_interop_tests --locked --test-threads 1",
    },
    {
      job: "interop-drift-gate",
      name: "Truststore malformed-input property tests",
      run: "cargo nextest run -p rmrtd-core --features host-crypto --test truststore_property_tests --locked --test-threads 1",
    },
  ],
  usesSteps: [
    { job: "ci", name: "Install cargo-deny", action: "taiki-e/install-action" },
    { job: "ci", name: "Setup Python", action: "actions/setup-python" },
    ...["ci", "interop-drift-gate"].flatMap((job) => [
      { job, name: "Checkout", action: "actions/checkout" },
      { job, name: "Install Rust toolchain", action: "dtolnay/rust-toolchain" },
      { job, name: "Install nextest", action: "taiki-e/install-action" },
      { job, name: "Cache cargo artifacts", action: "Swatinem/rust-cache" },
    ]),
  ],
});
const policyWorkflow = ciWorkflows.policy;
context.assertWorkflowPermissionsPolicy({
  path: policyWorkflow,
  workflow: { contents: "read" },
  jobs: {},
});
context.assertWorkflowPolicy({
  path: policyWorkflow,
  jobs: { policy: {} },
  runSteps: [
    {
      job: "policy",
      name: "Test release policy",
      run: "node --test scripts/tests/test_release_readiness.mjs",
    },
    {
      job: "policy",
      name: "Check repository policy",
      run: "node .release-readiness/scripts/run-consumer-check.mjs --policy-only",
    },
    {
      job: "policy",
      name: "Run release readiness checks",
      run: "node .release-readiness/scripts/run-consumer-check.mjs",
    },
  ],
  usesSteps: [
    { job: "policy", name: "Checkout", action: "actions/checkout" },
    { job: "policy", name: "Setup Node", action: "actions/setup-node" },
    {
      job: "policy",
      name: "Install Rust toolchain",
      action: "dtolnay/rust-toolchain",
    },
    {
      job: "policy",
      name: "Checkout release-readiness runner",
      action: "actions/checkout",
    },
  ],
});
// Bind the external core checkout to the reviewed commit and credential policy
// in the actual named step, rather than accepting matching text elsewhere.
context.requireMatch(
  policyWorkflow,
  /^      - name: Checkout release-readiness runner\n        uses: actions\/checkout@[0-9a-f]{40}\n        with:\n          repository: reallyme\/release-readiness\n          ref: 6586332b039ac6ca9723bc09bfc3003359132a6f\n          path: \.release-readiness\n          persist-credentials: false$/mu,
  "RELEASE_READINESS_RUNNER_CHECKOUT_CHANGED",
);
context.assertContains("rust-toolchain.toml", 'channel = "1.100.1"');
context.assertContains("Cargo.toml", 'resolver = "3"');
context.assertContains("Cargo.toml", 'edition = "2024"');
context.assertContains("Cargo.toml", 'license = "MIT OR Apache-2.0"');
context.assertNotContains("Cargo.toml", "[patch.crates-io]");

if (policyOnly) {
  console.log("RELEASE_READINESS_POLICY_VALID; published dependency gates not run");
} else {
  // Development bindings must never make a production release appear ready.
  context.runCommands([["python3", ["scripts/check_release_dependencies.py"]]]);
  context.assertCargoMetadataPolicy({ reallyMeLatestStableDependencies: true });
  console.log("RELEASE_READINESS_VALID");
}
