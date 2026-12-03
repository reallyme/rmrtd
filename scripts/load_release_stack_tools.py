# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Load immutable shared inspection tooling without vendoring it into the product."""
from __future__ import annotations
from contextlib import contextmanager
import hashlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

REVISION = "f8c19eccf302b113cd20716ce56a50689b0c40ec"
ARCHIVE_SHA256 = "74cdde9d7f061e54bb8d1a9cf89dc4e9f0356575905fb49360d11f3a8b79611e"
MAX_ARCHIVE_BYTES = 64 * 1024 * 1024

class ToolError(Exception):
    """A fixed, non-sensitive tooling failure."""

def git_environment() -> dict[str, str]:
    # Consumer review indexes and object directories belong to that repository;
    # carrying them into a separate repository changes Git object resolution.
    return {name: value for name, value in os.environ.items() if not name.startswith("GIT_")}

def authenticate_archive(archive: bytes) -> None:
    if len(archive) > MAX_ARCHIVE_BYTES or hashlib.sha256(archive).hexdigest() != ARCHIVE_SHA256:
        raise ToolError("RELEASE_STACK_TOOLS_CHANGED")

@contextmanager
def shared_tools(root: Path):
    """Authenticate the pinned inspection archive before importing any code."""
    with tempfile.TemporaryDirectory(prefix="release-stack-tools-") as temporary:
        directory = Path(temporary)
        environment = git_environment()
        candidates = (root.parent / "crypto", root / ".build/crypto-stack-tools")
        repository = None
        for candidate in candidates:
            result = subprocess.run(["git", "-C", str(candidate), "cat-file", "-e", REVISION + "^{commit}"],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False, env=environment)
            if result.returncode == 0:
                repository = candidate
                break
        if repository is None:
            repository = directory / "repository"
            subprocess.run(["git", "init", "--quiet", "--bare", str(repository)], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=environment)
            subprocess.run(["git", "-C", str(repository), "fetch", "--quiet", "--depth=1",
                            "https://github.com/reallyme/crypto.git", REVISION], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120, env=environment)
        with tempfile.TemporaryFile() as output:
            subprocess.run(["git", "-C", str(repository), "archive", "--format=tar", REVISION, "scripts",
                            "crates/crypto/core/tests/field_stack.rs", "rust-toolchain.toml", "Cargo.toml", "Cargo.lock"],
                           stdout=output, stderr=subprocess.DEVNULL, check=True, timeout=60, env=environment)
            output.seek(0)
            archive = output.read(MAX_ARCHIVE_BYTES + 1)
        authenticate_archive(archive)
        source = directory / "source"
        source.mkdir()
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as contents:
            contents.extractall(source, filter="data")
        scripts = str(source / "scripts")
        module_names = {p.stem for p in (source / "scripts").glob("*.py")}
        previous = {name: sys.modules.pop(name) for name in module_names if name in sys.modules}
        sys.path.insert(0, scripts)
        try:
            from sensitive_stack_error import StackCheckError
            try:
                yield source
            except StackCheckError as error:
                raise ToolError(str(error)) from None
        finally:
            sys.path.remove(scripts)
            for name in module_names:
                sys.modules.pop(name, None)
            sys.modules.update(previous)
