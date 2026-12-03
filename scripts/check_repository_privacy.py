#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Reject private paths and ignored files in the index or publishable history."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
from dataclasses import dataclass
from enum import Enum
from typing import Sequence
import zipfile


class PrivacyErrorReason(Enum):
    GIT_FAILED = "git_failed"
    INVALID_ENTRY = "invalid_entry"
    UNMERGED_INDEX = "unmerged_index"
    INVALID_IGNORE = "invalid_ignore"
    MISSING_POLICY = "missing_policy"
    INVALID_PUSH = "invalid_push"
    INVALID_ARTIFACT = "invalid_artifact"


class PrivacyError(Exception):
    def __init__(self, reason: PrivacyErrorReason) -> None:
        super().__init__(reason.value)
        self.reason = reason


@dataclass(frozen=True)
class Entry:
    path: bytes
    mode: bytes
    oid: bytes


PRIVATE_COMPONENTS = frozenset({".local", ".build"})
# Keep unconditional checks on clean CI checkouts. The fingerprints match
# case-folded names or adjacent components, independent of local Git rules.
PRIVATE_COMPONENT_DIGESTS = frozenset({
    "133bad62852e13a528d67cf3e1b397748070889addeb3fad579f1658ee60b0ee",
    "a1d1128ffe5a2849afb3ac4cad6413b6d75453babc7cac579b95c66a565fe4cc",
    "b951327c37d8a1ed4d5ed18908681f6aca718ecdfe174aa39cf2237547f92fe7",
    "e026f56c08dcdea441a2aa620ab410ce91162062609b2430f5a13bc9b7cf93f1",
})
PRIVATE_PAIR_DIGESTS = frozenset({
    "4737b4cc76e1a3a3bd6af471fa4a165d8ef098ee19804bc64dee312a230d01c6",
    "bbed4260694bbc0ce0bc2ec79438067e46a0265c95c791fb34e9c5c0daae8bb4",
    "d887e057fa0fb4ee018d9a1a40a7798c7a294688b585e845f273ab00245c8410",
    "7d70e2ae80e75326710b11b60a9fb0472505e853f9c4f1382494cc5fe6e7ac0d",
})
MAX_IGNORE_BYTES = 1024 * 1024
MAX_ARTIFACT_ENTRIES = 100_000
MAX_ARTIFACT_PATH_BYTES = 4096
OBJECT_ID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")


def git(root: Path, *args: str, data: bytes | None = None,
        allowed: tuple[int, ...] = (0,)) -> bytes:
    result = subprocess.run(
        ["git", "-C", str(root), *args], input=data,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
    )
    if result.returncode not in allowed:
        raise PrivacyError(PrivacyErrorReason.GIT_FAILED)
    return result.stdout


def entries(root: Path, revision: str | None) -> tuple[Entry, ...]:
    if revision is None:
        raw = git(root, "ls-files", "--stage", "-z")
    else:
        raw = git(root, "ls-tree", "-r", "-z", "--full-tree", revision)
    result: list[Entry] = []
    for record in raw.split(b"\0"):
        if not record:
            continue
        header, separator, path = record.partition(b"\t")
        fields = header.split()
        if not separator or len(fields) != 3:
            raise PrivacyError(PrivacyErrorReason.INVALID_ENTRY)
        if revision is None:
            mode, oid, stage = fields
            if stage != b"0":
                raise PrivacyError(PrivacyErrorReason.UNMERGED_INDEX)
        else:
            mode, _, oid = fields
        parts = PurePosixPath(os.fsdecode(path)).parts
        if not parts or any(part in {"..", "/"} for part in parts):
            raise PrivacyError(PrivacyErrorReason.INVALID_ENTRY)
        result.append(Entry(path, mode, oid))
    return tuple(result)


def ignore_blobs(root: Path, snapshot: Sequence[Entry]) -> dict[bytes, bytes]:
    result: dict[bytes, bytes] = {}
    for entry in snapshot:
        if entry.path.rsplit(b"/", 1)[-1] != b".gitignore":
            continue
        if entry.mode not in {b"100644", b"100755"}:
            raise PrivacyError(PrivacyErrorReason.INVALID_IGNORE)
        size = git(root, "cat-file", "-s", entry.oid.decode("ascii")).strip()
        if not size.isdigit() or int(size) > MAX_IGNORE_BYTES:
            raise PrivacyError(PrivacyErrorReason.INVALID_IGNORE)
        result[entry.path] = git(root, "cat-file", "blob", entry.oid.decode("ascii"))
    return result


def local_excludes(root: Path) -> bytes:
    # Resolve through Git so linked worktrees use the shared repository policy.
    raw_path = git(root, "rev-parse", "--path-format=absolute", "--git-path", "info/exclude")
    path = Path(os.fsdecode(raw_path.removesuffix(b"\n")))
    try:
        mode = path.stat().st_mode
    except FileNotFoundError:
        return b""
    if not stat.S_ISREG(mode):
        raise PrivacyError(PrivacyErrorReason.INVALID_IGNORE)
    with path.open("rb") as stream:
        content = stream.read(MAX_IGNORE_BYTES + 1)
    if len(content) > MAX_IGNORE_BYTES:
        raise PrivacyError(PrivacyErrorReason.INVALID_IGNORE)
    return content


class IgnorePolicy:
    """Ask Git itself to evaluate a captured repository policy."""

    def __init__(self, blobs: dict[bytes, bytes], *, excludes: bytes = b"") -> None:
        self._temporary = tempfile.TemporaryDirectory(prefix="repository-privacy-")
        self.root = Path(self._temporary.name)
        for path, content in blobs.items():
            target = self.root / os.fsdecode(path)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
        # Isolate the evaluator from inherited worktree/index settings and global
        # excludes. Otherwise a developer's configuration could change CI policy.
        self.environment = {
            key: value for key, value in os.environ.items()
            if not key.startswith("GIT_")
        }
        self.environment.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull})
        # Git clients can ship without templates. Create the policy file even
        # when the evaluator was initialised with no template directory.
        self._run("init", "--quiet", "--template=")
        exclude_file = self.root / ".git/info/exclude"
        exclude_file.parent.mkdir(parents=True, exist_ok=True)
        exclude_file.write_bytes(excludes)

    def _run(self, *args: str, data: bytes | None = None,
             allowed: tuple[int, ...] = (0,)) -> bytes:
        result = subprocess.run(
            ["git", "-C", str(self.root), "-c", "core.excludesFile=" + os.devnull, *args],
            input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=self.environment, check=False,
        )
        if result.returncode not in allowed:
            raise PrivacyError(PrivacyErrorReason.GIT_FAILED)
        return result.stdout

    def ignored(self, paths: Sequence[bytes]) -> set[bytes]:
        if not paths:
            return set()
        raw = self._run("check-ignore", "--no-index", "-z", "--stdin",
                        data=b"\0".join(paths) + b"\0", allowed=(0, 1))
        return {path for path in raw.split(b"\0") if path}

    def close(self) -> None:
        self._temporary.cleanup()


def fingerprint(value: str) -> str:
    return hashlib.sha256(os.fsencode(value)).hexdigest()


def private_path(path: bytes) -> bool:
    parts = os.fsdecode(path).casefold().split("/")
    if any(part in PRIVATE_COMPONENTS or fingerprint(part) in PRIVATE_COMPONENT_DIGESTS
           for part in parts):
        return True
    return any(fingerprint(first + "/" + second) in PRIVATE_PAIR_DIGESTS
               for first, second in zip(parts, parts[1:]))


def blocked_paths(paths: Sequence[bytes], policies: Sequence[IgnorePolicy]) -> set[bytes]:
    blocked = {path for path in paths if private_path(path)}
    for policy in policies:
        blocked.update(policy.ignored(paths))
    return blocked


def commit_oid(root: Path, revision: str) -> str:
    return git(root, "rev-parse", "--verify", "--end-of-options",
               revision + "^{commit}").decode("ascii").strip()


def history_commits(root: Path, tips: Sequence[str]) -> list[str]:
    resolved = [commit_oid(root, tip) for tip in tips]
    if not resolved:
        return []
    if git(root, "rev-parse", "--is-shallow-repository").strip() != b"false":
        raise PrivacyError(PrivacyErrorReason.GIT_FAILED)
    return git(root, "rev-list", *resolved).decode("ascii").splitlines()


def push_tips(data: str) -> list[str]:
    tips: list[str] = []
    for line in data.splitlines():
        fields = line.split()
        if len(fields) != 4 or not OBJECT_ID.fullmatch(fields[1]) or not OBJECT_ID.fullmatch(fields[3]):
            raise PrivacyError(PrivacyErrorReason.INVALID_PUSH)
        if set(fields[1]) != {"0"}:
            tips.append(fields[1])
    return tips


def check(root: Path, *, index: bool, tips: Sequence[str]) -> list[dict[str, str]]:
    staged = entries(root, None)
    current_blobs = ignore_blobs(root, staged)
    if b".gitignore" not in current_blobs:
        raise PrivacyError(PrivacyErrorReason.MISSING_POLICY)
    policies: dict[tuple[tuple[bytes, bytes], ...], IgnorePolicy] = {}

    def policy(blobs: dict[bytes, bytes]) -> IgnorePolicy:
        key = tuple(sorted(blobs.items()))
        if key not in policies:
            policies[key] = IgnorePolicy(blobs)
        return policies[key]

    findings: list[dict[str, str]] = []
    # Evaluate local exclusions separately so a staged negation cannot
    # expose material that the checkout has already excluded.
    local_policy = IgnorePolicy({}, excludes=local_excludes(root))
    try:
        current_policy = policy(current_blobs)
        snapshots = [("index", staged)] if index else []
        for oid in history_commits(root, tips):
            snapshots.append((oid, entries(root, oid)))
        # Include the publication tip's policy when inspecting its ancestors, so
        # adding an ignore rule cannot leave old copies publishable in history.
        tip_policies = [policy(ignore_blobs(root, entries(root, commit_oid(root, tip))))
                        for tip in tips]
        for label, snapshot in snapshots:
            own_policy = policy(ignore_blobs(root, snapshot))
            blocked = blocked_paths([entry.path for entry in snapshot],
                                    [current_policy, own_policy, *tip_policies, local_policy])
            for path in sorted(blocked):
                findings.append({"snapshot": label, "path": os.fsdecode(path)})
    finally:
        local_policy.close()
        for value in policies.values():
            value.close()
    return findings


def artifact_paths(artifact: Path) -> list[bytes]:
    """Inspect archive members without extracting potentially hostile paths."""
    paths: list[str] = []

    def add(path: str, *, directory: bool, link: bool) -> None:
        if link or len(paths) >= MAX_ARTIFACT_ENTRIES:
            raise PrivacyError(PrivacyErrorReason.INVALID_ARTIFACT)
        if len(os.fsencode(path)) > MAX_ARTIFACT_PATH_BYTES:
            raise PrivacyError(PrivacyErrorReason.INVALID_ARTIFACT)
        paths.append(path.rstrip("/") + "/" if directory else path)

    if artifact.is_symlink():
        raise PrivacyError(PrivacyErrorReason.INVALID_ARTIFACT)
    if artifact.is_dir():
        for path in artifact.rglob("*"):
            add(path.relative_to(artifact).as_posix(), directory=path.is_dir(), link=path.is_symlink())
    elif zipfile.is_zipfile(artifact):
        with zipfile.ZipFile(artifact) as archive:
            for item in archive.infolist():
                add(item.filename, directory=item.is_dir(),
                    link=stat.S_ISLNK(item.external_attr >> 16))
    elif tarfile.is_tarfile(artifact):
        with tarfile.open(artifact, "r:*") as archive:
            for item in archive:
                if not item.isdir() and not item.isfile():
                    raise PrivacyError(PrivacyErrorReason.INVALID_ARTIFACT)
                add(item.name, directory=item.isdir(), link=item.issym() or item.islnk())
    else:
        raise PrivacyError(PrivacyErrorReason.INVALID_ARTIFACT)
    normalized: list[bytes] = []
    for path in paths:
        parts = PurePosixPath(path).parts
        if not parts or path.startswith("/") or ".." in parts or "\\" in path or "\0" in path:
            raise PrivacyError(PrivacyErrorReason.INVALID_ARTIFACT)
        normal = PurePosixPath(*parts).as_posix()
        normalized.append(os.fsencode(normal + "/" if path.endswith("/") else normal))
    return normalized


def check_artifact(root: Path, artifact: Path) -> list[dict[str, str]]:
    paths = artifact_paths(artifact)
    captured = local_excludes(root)
    policy = IgnorePolicy(ignore_blobs(root, entries(root, None)))
    try:
        local_policy = IgnorePolicy({}, excludes=captured)
        try:
            blocked = blocked_paths(paths, [policy, local_policy])
            return [{"snapshot": "artifact", "path": os.fsdecode(path)} for path in sorted(blocked)]
        finally:
            local_policy.close()
    finally:
        policy.close()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--index", action="store_true", help="check the complete staged tree")
    parser.add_argument("--history", action="append", default=[], metavar="REF",
                        help="check every ancestor of REF; repeat for multiple refs")
    parser.add_argument("--pre-push", action="store_true", help="read Git's update list on stdin")
    parser.add_argument("--artifact", action="append", default=[], type=Path,
                        help="also inspect a staged directory, tar, .crate, or zip without extraction")
    args = parser.parse_args(argv)
    try:
        root = Path(os.fsdecode(git(Path.cwd(), "rev-parse", "--show-toplevel")).strip())
        tips = list(args.history)
        if args.pre_push:
            tips.extend(push_tips(sys.stdin.read()))
        findings = check(root, index=args.index or not tips, tips=tips)
        for artifact in args.artifact:
            findings.extend(check_artifact(root, artifact))
        for finding in findings:
            path = finding["path"]
            if private_path(os.fsencode(path)):
                finding = {**finding, "path": "[excluded]"}
            print(json.dumps(finding, ensure_ascii=True), file=sys.stderr)
        if findings:
            print("Repository privacy policy rejected excluded paths.", file=sys.stderr)
            return 1
        return 0
    except PrivacyError as error:
        print("Repository privacy check failed: " + error.reason.value, file=sys.stderr)
        return 2
    except (OSError, UnicodeError, ValueError, tarfile.TarError, zipfile.BadZipFile):
        print("Repository privacy check failed: local_io", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
