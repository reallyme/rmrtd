#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Review the Cargo archives and publish the same bytes in dependency order."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from enum import Enum
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.request import urlopen

from check_repository_privacy import PrivacyError, artifact_paths, check, check_artifact

ROOT = Path(__file__).resolve().parents[1]
PUBLISH_ORDER = (
    "rmrtd-cbor", "rmrtd-proto", "rmrtd-types", "rmrtd-crypto", "rmrtd-core", "rmrtd-proto-codec",
    "rmrtd",
)
RELEASE_VERSION = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\Z")
COMMIT_SHA = re.compile(r"[0-9a-f]{40}\Z")
MAX_PUBLISH_ATTEMPTS = 12
REGISTRY_RETRY_SECONDS = 5
MAX_REGISTRY_ATTEMPTS = 24


class Reason(Enum):
    INPUT = "invalid_release_input"
    SOURCE = "release_source_mismatch"
    WORKSPACE = "unexpected_publishable_workspace"
    ORDER = "invalid_workspace_dependency_order"
    PRIVACY = "release_privacy_check_failed"
    PACKAGE = "cargo_package_failed"
    VERIFY = "archive_build_failed"
    ARCHIVES = "reviewed_archive_set_invalid"
    DIGEST = "archive_digest_mismatch"
    REGISTRY = "registry_archive_unavailable"
    PUBLISH = "cargo_publish_failed"
    IO = "release_io_failed"


class ReleaseError(Exception):
    def __init__(self, reason: Reason) -> None:
        self.reason = reason
        super().__init__(reason.value)


@dataclass(frozen=True)
class Candidate:
    version: str
    sha: str
    archives: Path

    def filename(self, crate: str) -> str:
        return f"{crate}-{self.version}.crate"


def execute(arguments: list[str], *, token: str | None = None) -> subprocess.CompletedProcess[str]:
    environment = {key: value for key, value in os.environ.items() if key != "CARGO_REGISTRY_TOKEN"}
    if token is not None:
        environment["CARGO_REGISTRY_TOKEN"] = token
    return subprocess.run(arguments, cwd=ROOT, env=environment, capture_output=True,
                          text=True, timeout=1500, check=False)


def require_success(result: subprocess.CompletedProcess[str], reason: Reason) -> str:
    if result.returncode:
        if result.stderr:
            print(result.stderr, file=sys.stderr, end="")
        raise ReleaseError(reason)
    return result.stdout


def validate_order(packages: list[dict], version: str) -> None:
    public = {package["name"]: package for package in packages if package["publish"] != []}
    if set(public) != set(PUBLISH_ORDER) or any(
        package["version"] != version or package["publish"] not in (None, ["crates-io"])
        for package in public.values()
    ):
        raise ReleaseError(Reason.WORKSPACE)
    positions = {name: position for position, name in enumerate(PUBLISH_ORDER)}
    for name, package in public.items():
        for dependency in package["dependencies"]:
            if dependency.get("path") is None or dependency["kind"] == "dev":
                continue
            preceding = positions.get(dependency["name"])
            if preceding is None or preceding >= positions[name]:
                raise ReleaseError(Reason.ORDER)


def check_candidate(candidate: Candidate) -> None:
    actual = require_success(execute(["git", "rev-parse", "--verify", "HEAD"]), Reason.SOURCE).strip()
    if actual != candidate.sha:
        raise ReleaseError(Reason.SOURCE)
    if check(ROOT, index=True, tips=(candidate.sha,)):
        raise ReleaseError(Reason.PRIVACY)
    output = require_success(execute(["cargo", "metadata", "--no-deps", "--locked", "--format-version", "1"]),
                             Reason.WORKSPACE)
    validate_order(json.loads(output)["packages"], candidate.version)


def check_archive(archive: Path) -> None:
    if archive.is_symlink() or not archive.is_file():
        raise ReleaseError(Reason.ARCHIVES)
    if check_artifact(ROOT, archive) or any(
        {"vectors", "conformance"}.intersection(os.fsdecode(path).casefold().split("/"))
        for path in artifact_paths(archive)
    ):
        raise ReleaseError(Reason.PRIVACY)


def verify_extracted_crates(candidate: Candidate, archives: Path, extracted: Path) -> None:
    extracted.mkdir()
    members = [f"{name}-{candidate.version}" for name in PUBLISH_ORDER]
    for name in PUBLISH_ORDER:
        with tarfile.open(archives / candidate.filename(name), "r:gz") as archive:
            archive.extractall(extracted, filter="data")
    # Resolve the normalized archive manifests against the exact committed
    # lockfile. The patches refer only to archives from this same preflight.
    workspace = '[workspace]\nresolver = "3"\nmembers = ' + json.dumps(members) + "\n\n[patch.crates-io]\n"
    workspace += "".join(f'{name} = {{ path = "{member}" }}\n' for name, member in zip(PUBLISH_ORDER, members, strict=True))
    manifest = extracted / "Cargo.toml"
    manifest.write_text(workspace, encoding="utf-8")
    shutil.copyfile(ROOT / "Cargo.lock", extracted / "Cargo.lock")
    require_success(execute(["cargo", "fetch", "--locked", "--manifest-path", str(manifest)]), Reason.VERIFY)
    require_success(execute(["cargo", "check", "--workspace", "--all-features", "--locked", "--offline",
                            "--manifest-path", str(manifest)]), Reason.VERIFY)


def inspect(candidate: Candidate, working: Path, *, allow_dirty: bool) -> None:
    if candidate.archives.exists() or candidate.archives.is_symlink():
        raise ReleaseError(Reason.ARCHIVES)
    target = working / "package-target"
    arguments = ["cargo", "package", "--workspace", "--all-features", "--locked", "--no-verify",
                 "--target-dir", str(target)]
    if allow_dirty:
        arguments.append("--allow-dirty")
    require_success(execute(arguments), Reason.PACKAGE)
    archives = target / "package"
    for name in PUBLISH_ORDER:
        check_archive(archives / candidate.filename(name))
    verify_extracted_crates(candidate, archives, working / "extracted")
    candidate.archives.mkdir()
    for name in PUBLISH_ORDER:
        filename = candidate.filename(name)
        shutil.copyfile(archives / filename, candidate.archives / filename)
    print(f"Built and reviewed {len(PUBLISH_ORDER)} Cargo archives in dependency order.")


def digest(archive: Path) -> str:
    with archive.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def registry_digest(candidate: Candidate, crate: str) -> str | None:
    url = f"https://static.crates.io/crates/{crate}/{candidate.filename(crate)}"
    try:
        with urlopen(url, timeout=25) as stream:
            return hashlib.file_digest(stream, "sha256").hexdigest()
    except HTTPError as error:
        error.close()
        if error.code not in (403, 404):
            raise ReleaseError(Reason.REGISTRY) from None
        return None
    except (URLError, TimeoutError):
        raise ReleaseError(Reason.REGISTRY) from None


def verify_registry(candidate: Candidate, crate: str, expected: str, *, wait: bool) -> bool:
    attempts = MAX_REGISTRY_ATTEMPTS if wait else 1
    for attempt in range(attempts):
        actual = registry_digest(candidate, crate)
        if actual is not None:
            if actual != expected:
                raise ReleaseError(Reason.DIGEST)
            return True
        if attempt + 1 < attempts:
            time.sleep(REGISTRY_RETRY_SECONDS)
    return False


def needs_index_update(output: str, earlier: tuple[str, ...]) -> bool:
    missing = re.findall(r"(?:no matching package named|failed to select a version for the requirement) `([a-z0-9-]+)", output)
    return bool(missing) and all(name in earlier for name in missing)


def publish_one(candidate: Candidate, crate: str, expected: str, earlier: tuple[str, ...], target: Path, token: str) -> None:
    if verify_registry(candidate, crate, expected, wait=False):
        print(f"Verified existing {crate} {candidate.version}.", flush=True)
        return
    options = ["--package", crate, "--all-features", "--locked", "--no-verify", "--target-dir", str(target)]
    for attempt in range(1, MAX_PUBLISH_ATTEMPTS + 1):
        packaged = execute(["cargo", "package", *options])
        if packaged.returncode:
            if not needs_index_update(packaged.stderr, earlier) or attempt == MAX_PUBLISH_ATTEMPTS:
                require_success(packaged, Reason.PACKAGE)
            time.sleep(15)
            continue
        repacked = target / "package" / candidate.filename(crate)
        check_archive(repacked)
        if digest(repacked) != expected:
            raise ReleaseError(Reason.DIGEST)
        result = execute(["cargo", "publish", "--registry", "crates-io", *options], token=token)
        diagnostics = (result.stdout + "\n" + result.stderr).replace(token, "[redacted]")
        if result.returncode == 0 or re.search(r"already (?:uploaded|exists)|previously uploaded", diagnostics, re.I):
            if not verify_registry(candidate, crate, expected, wait=True):
                raise ReleaseError(Reason.REGISTRY)
            print(f"Verified published {crate} {candidate.version}.", flush=True)
            return
        if attempt < MAX_PUBLISH_ATTEMPTS:
            if re.search(r"too many requests|rate[ -]limit", diagnostics, re.I):
                time.sleep(60)
                continue
            if needs_index_update(diagnostics, earlier):
                time.sleep(15)
                continue
        print(diagnostics, file=sys.stderr, end="")
        raise ReleaseError(Reason.PUBLISH)


def publish(candidate: Candidate, working: Path) -> None:
    token = os.environ.get("CARGO_REGISTRY_TOKEN", "")
    if (
        not token or os.environ.get("GITHUB_ACTIONS") != "true"
        or os.environ.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
        or os.environ.get("GITHUB_WORKFLOW_REF") != "reallyme/rmrtd/.github/workflows/crates-release.yml@refs/heads/main"
    ):
        raise ReleaseError(Reason.INPUT)
    if candidate.archives.is_symlink() or not candidate.archives.is_dir():
        raise ReleaseError(Reason.ARCHIVES)
    if {path.name for path in candidate.archives.iterdir()} != {candidate.filename(name) for name in PUBLISH_ORDER}:
        raise ReleaseError(Reason.ARCHIVES)
    reviewed = {}
    for name in PUBLISH_ORDER:
        archive = candidate.archives / candidate.filename(name)
        check_archive(archive)
        reviewed[name] = digest(archive)
    target = working / "package-target"
    for position, name in enumerate(PUBLISH_ORDER):
        publish_one(candidate, name, reviewed[name], PUBLISH_ORDER[:position], target, token)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("inspect", "publish"))
    parser.add_argument("--allow-dirty", action="store_true", help="allow local inspection before committing")
    args = parser.parse_args()
    version = os.environ.get("RELEASE_VERSION", "")
    sha = os.environ.get("SOURCE_SHA", "")
    archives = Path(os.environ.get("CRATE_ARCHIVE_DIR", ""))
    try:
        if (not RELEASE_VERSION.fullmatch(version) or not COMMIT_SHA.fullmatch(sha) or not archives.is_absolute()
                or (args.allow_dirty and (args.mode == "publish" or os.environ.get("GITHUB_ACTIONS") == "true"))):
            raise ReleaseError(Reason.INPUT)
        candidate = Candidate(version, sha, archives)
        check_candidate(candidate)
        with tempfile.TemporaryDirectory(prefix="rmrtd-crate-release-") as temporary:
            if args.mode == "inspect":
                inspect(candidate, Path(temporary), allow_dirty=args.allow_dirty)
            else:
                publish(candidate, Path(temporary))
    except ReleaseError as error:
        print(error.reason.value, file=sys.stderr)
        return 1
    except PrivacyError:
        print(Reason.PRIVACY.value, file=sys.stderr)
        return 1
    except (OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired, tarfile.TarError):
        print(Reason.IO.value, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
