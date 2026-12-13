# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Attach the schema owner's license to generated application bindings."""

from enum import Enum
from pathlib import Path
import sys

HEADER = (
    b"// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited\n"
    b"// SPDX-License-Identifier: MIT OR Apache-2.0\n"
)
SOURCE_SUFFIXES = frozenset({".rs", ".swift", ".java"})
MAX_SOURCE_BYTES = 16 * 1024 * 1024


class HeaderErrorReason(Enum):
    ARGUMENT = "GENERATED_HEADER_ARGUMENT_INVALID"
    INPUT = "GENERATED_HEADER_INPUT_INVALID"
    SIZE = "GENERATED_HEADER_SOURCE_TOO_LARGE"
    OWNERSHIP = "GENERATED_HEADER_OWNERSHIP_CONFLICT"


class HeaderError(Exception):
    def __init__(self, reason: HeaderErrorReason):
        self.reason = reason
        super().__init__(reason.value)


def add_headers(directory: Path) -> int:
    """Preserve generator attribution and reject conflicting ownership notices."""
    if directory.is_symlink() or not directory.is_dir():
        raise HeaderError(HeaderErrorReason.INPUT)
    changed = 0
    for path in sorted(directory.rglob("*")):
        if path.suffix not in SOURCE_SUFFIXES:
            continue
        if path.is_symlink() or not path.is_file():
            raise HeaderError(HeaderErrorReason.INPUT)
        with path.open("rb") as stream:
            source = stream.read(MAX_SOURCE_BYTES + 1)
        if len(source) > MAX_SOURCE_BYTES:
            raise HeaderError(HeaderErrorReason.SIZE)
        if source.startswith(HEADER):
            continue
        # Existing third-party notices must not acquire a different license
        # merely because they were placed in an application output directory.
        for line in source.splitlines():
            if not line.strip():
                continue
            if not line.startswith(b"//"):
                break
            if b"SPDX-" in line or b"Copyright" in line or b"copyright" in line:
                raise HeaderError(HeaderErrorReason.OWNERSHIP)
        source.decode("utf-8")
        if len(source) + len(HEADER) > MAX_SOURCE_BYTES:
            raise HeaderError(HeaderErrorReason.SIZE)
        path.write_bytes(HEADER + source)
        changed += 1
    return changed


def main() -> int:
    try:
        if len(sys.argv) < 2:
            raise HeaderError(HeaderErrorReason.ARGUMENT)
        for argument in sys.argv[1:]:
            add_headers(Path(argument))
        return 0
    except HeaderError as error:
        print(error.reason.value, file=sys.stderr)
    except (OSError, UnicodeError):
        print(HeaderErrorReason.INPUT.value, file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
