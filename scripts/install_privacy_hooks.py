#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Enable repository privacy hooks without replacing an existing hook setup."""
from __future__ import annotations

from pathlib import Path
import subprocess
import sys

from check_repository_privacy import PrivacyError, git


def main() -> int:
    try:
        root = Path(git(Path.cwd(), "rev-parse", "--show-toplevel").decode().strip())
        configured = git(root, "config", "--get", "core.hooksPath", allowed=(0, 1)).decode().strip()
        if configured and configured != ".githooks":
            print("Existing hooksPath requires manual hook composition.", file=sys.stderr)
            return 1
        if not configured:
            hook_dir = Path(git(root, "rev-parse", "--git-path", "hooks").decode().strip())
            if not hook_dir.is_absolute():
                hook_dir = root / hook_dir
            if hook_dir.exists() and any(path.is_file() and not path.name.endswith(".sample")
                                         for path in hook_dir.iterdir()):
                print("Existing hooks require manual hook composition.", file=sys.stderr)
                return 1
        for name in ("pre-commit", "pre-push"):
            path = root / ".githooks" / name
            path.chmod(path.stat().st_mode | 0o111)
        result = subprocess.run(["git", "-C", str(root), "config", "--local",
                                 "core.hooksPath", ".githooks"], check=False)
        return 0 if result.returncode == 0 else 1
    except (PrivacyError, OSError, UnicodeError):
        print("Privacy hook installation failed; existing hooks were preserved.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
