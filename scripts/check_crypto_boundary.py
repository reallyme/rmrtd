# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Check that the portable crate and facade graphs exclude host crypto."""
from pathlib import Path
import subprocess
import sys

HOST_PACKAGES = frozenset({'openssl', 'openssl-sys', 'openssl-src'})

def portable_graph(output: str, root: str) -> bool:
    packages = {line.split()[0] for line in output.splitlines() if line.strip()}
    return {root, 'rmrtd-core'}.issubset(packages) and packages.isdisjoint(HOST_PACKAGES)

def main() -> int:
    for root in ('rmrtd-core', 'rmrtd'):
        result = subprocess.run(
            ['cargo', 'tree', '-p', root, '--locked',
             '--edges', 'normal', '--prefix', 'none', '--format', '{p}'],
            cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, check=False,
        )
        if result.returncode or not portable_graph(result.stdout, root):
            print('CRYPTO_BOUNDARY_INVALID', file=sys.stderr)
            return 1
    print('CRYPTO_BOUNDARY_VALID')
    return 0

if __name__ == '__main__':
    sys.exit(main())
