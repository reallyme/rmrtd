# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Retain independent IM zero-nonce transcripts and complete fuzz-stage fixtures."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from generate import ROOT, parameters, transcript

TARGET = ROOT / 'vectors/pace/integrated_boundaries.json'
FUZZ = ROOT / 'vectors/pace/integrated_fuzz.bin'


def build():
    rows = []
    for params in parameters(include_legacy_im=True):
        for suite in range(4):
            for kind in ('zero_chip_nonce', 'zero_terminal_nonce'):
                row = transcript(
                    params, 'im', suite,
                    nonce=bytes(16 if suite < 2 else 32) if kind == 'zero_chip_nonce' else None,
                    t=bytes((16, 16, 24, 32)[suite]) if kind == 'zero_terminal_nonce' else None,
                )
                row['id'] += '_' + kind
                rows.append(row)
    return dict(schema_version=1, data_class='public_synthetic_protocol_vectors',
                source_section='ICAO Doc 9303-11 4.4.3.3.2; Appendix B.2', cases=rows)


def fuzz_fixtures():
    # Trusted synthetic corpus only: domain, suite and seven u16-length frames.
    source = json.loads((ROOT / 'vectors/pace/synthetic_transcripts.json').read_text())
    result = bytearray(b'IM01')
    rows = [row for row in source['cases'] if '_im_' in row['id']]
    if len(rows) != 52:
        raise ValueError('incomplete standardized IM matrix')
    for row in rows:
        result.extend((row['domain'], int(row['oid'][-2:], 16)))
        for encoded in [*row['entropy'], *row['responses']]:
            value = bytes.fromhex(encoded)
            result.extend(len(value).to_bytes(2, 'big'))
            result.extend(value)
    return bytes(result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    result, fixtures = build(), fuzz_fixtures()
    if args.check:
        if result != json.loads(TARGET.read_text()) or fixtures != FUZZ.read_bytes():
            raise ValueError('independent IM fixture mismatch')
    else:
        TARGET.write_text(json.dumps(result, indent=2) + '\n')
        FUZZ.write_bytes(fixtures)
    print('PACE_IM_VECTORS_VERIFIED' if args.check else 'PACE_IM_VECTORS_WRITTEN', len(result['cases']))


if __name__ == '__main__':
    main()
