# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Generate independent protected PACE restart fixtures using OpenSSL."""
from __future__ import annotations

import argparse
import json

from generate import crypt, frame, mac, padded, ROOT

TARGET = ROOT / 'vectors/pace/protected_restart.json'


def unpack(raw):
    header = raw[:4]
    if len(raw) == 5:
        return header, b'', raw[4:]
    if raw[4]:
        size, begin = raw[4], 5
    else:
        size, begin = int.from_bytes(raw[5:7], 'big'), 7
    return header, raw[begin:begin + size], raw[begin + size:]


def seal(suite, encryption, authentication, counter, raw, response=False):
    # ICAO Doc 9303-11 9.8: fixture code implements framing independently.
    block = 8 if suite == 0 else 16
    ssc = counter.to_bytes(block, 'big')
    iv = bytes(block) if suite == 0 else crypt(suite, encryption, ssc)
    if response:
        payload, status = raw[:-2], raw[-2:]
        body = frame(0x87, b'\x01' + crypt(suite, encryption, padded(payload, block), iv)) if payload else b''
        body += frame(0x99, status)
        message = ssc + body
    else:
        header, payload, expected = unpack(raw)
        header = bytes([header[0] | 0x0c]) + header[1:]
        body = frame(0x87, b'\x01' + crypt(suite, encryption, padded(payload, block), iv)) if payload else b''
        body += frame(0x97, expected) if expected else b''
        message = ssc + padded(header, block) + body
    tag = mac(suite, authentication, padded(message, block) if suite else message)
    body += frame(0x8e, tag)
    if response:
        return body + bytes.fromhex('9000')
    return header + bytes([len(body)]) + body + b'\0'


def build():
    official = json.loads((ROOT / 'vectors/pace/icao_worked_examples.json').read_text())['cases']
    matrix = json.loads((ROOT / 'vectors/pace/synthetic_transcripts.json').read_text())['cases']
    selected = [next(row for row in matrix if row['id'] == 'matrix_13_gm_0'), official[0]]
    selected.extend(next(row for row in matrix if row['id'] == f'matrix_13_gm_{suite}') for suite in (2, 3))
    rows = []
    for suite, row in enumerate(selected):
        width = {0: 24, 1: 16, 2: 24, 3: 32}[suite]
        encryption = bytes.fromhex('1032547698badcfe0123456789abcdef1032547698badcfe') if suite == 0 else b'\x10' * width
        authentication = bytes.fromhex('fedcba98765432100123456789abcdeffedcba9876543210') if suite == 0 else b'\x20' * width
        commands = [seal(suite, encryption, authentication, 2 * index + 1, bytes.fromhex(raw)).hex() for index, raw in enumerate(row['commands'])]
        responses = [seal(suite, encryption, authentication, 2 * index + 2, bytes.fromhex(raw), True).hex() for index, raw in enumerate(row['responses'])]
        invalid = bytearray.fromhex(row['responses'][4])
        # Selected responses begin with 7C, length, 86, length, then token.
        if invalid[2:4] != bytes.fromhex('8608'):
            raise ValueError('unexpected public fixture token layout')
        invalid[4] ^= 1
        bad_token = seal(suite, encryption, authentication, 10, bytes(invalid), True)
        followup = seal(suite, bytes.fromhex(row['encryption_key']), bytes.fromhex(row['authentication_key']), 1, bytes.fromhex('00b0000004'))
        rows.append(dict(case_id=row['id'], suite=suite, old_encryption=encryption.hex(), old_authentication=authentication.hex(), commands=commands, responses=responses, invalid_token_response=bad_token.hex(), fresh_command=followup.hex()))
    return dict(schema_version=1, data_class='public_synthetic_protocol_vectors', cases=rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    result = build()
    if args.check:
        if result != json.loads(TARGET.read_text()):
            raise ValueError('protected restart fixture mismatch')
    else:
        TARGET.write_text(json.dumps(result, indent=2) + '\n')
    print('PACE_RESTART_VERIFIED' if args.check else 'PACE_RESTART_WRITTEN', len(result['cases']))


if __name__ == '__main__':
    main()
