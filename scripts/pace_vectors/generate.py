# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Generate public PACE vectors with independent integers and OpenSSL ciphers."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[2]
TARGET = ROOT / 'vectors/pace/synthetic_transcripts.json'
C0 = {16: bytes.fromhex('a668892a7c41e3ca739f40b057d85904'), 32: bytes.fromhex('d463d65234124ef7897054986dca0a174e28df758cbaa03f240616414d5a1676')}
C1 = {16: bytes.fromhex('a4e136ac725f738b01c1f60217c188ad'), 32: bytes.fromhex('54bd7255f0aaf831bec3423fcf39d69b6cbf066677d0faae5aadd99df8e53517')}


def node(data: bytes, offset: int = 0):
    """Read only the retained, trusted public-parameter fixture's DER frames."""
    tag = data[offset]
    size = data[offset + 1]
    offset += 2
    if size & 128:
        count = size & 127
        size = int.from_bytes(data[offset:offset + count], 'big')
        offset += count
    end = offset + size
    if end > len(data):
        raise ValueError('damaged public parameter fixture')
    return tag, data[offset:end], end


def fields(data: bytes):
    result = []
    offset = 0
    while offset < len(data):
        tag, value, offset = node(data, offset)
        result.append((tag, value))
    return result


def parameters(include_legacy_im=False):
    rows = json.loads((ROOT / 'vectors/positive/security_standard_domains.json').read_text())['domains']
    for row in rows:
        if row['id'] not in (0, 1, 2, 12, 13, 14, 15, 16, 17, 18) and not (include_legacy_im and row['id'] in (8, 9, 11)):
            continue
        params = fields(fields(node(bytes.fromhex(row['algorithm_hex']))[1])[1][1])
        if row['id'] < 3:
            p, g, q = (int.from_bytes(value, 'big') for _, value in params[:3])
            a = b = 0
        else:
            p = int.from_bytes(fields(params[1][1])[1][1], 'big')
            a, b = (int.from_bytes(value, 'big') for _, value in fields(params[2][1])[:2])
            q = int.from_bytes(params[4][1], 'big')
            width = (p.bit_length() + 7) // 8
            g = (int.from_bytes(params[3][1][1:1 + width], 'big'), int.from_bytes(params[3][1][1 + width:], 'big'))
        yield row['id'], p, q, g, a, b


def add(left, right, p, a):
    if left is None:
        return right
    if right is None:
        return left
    x1, y1 = left
    x2, y2 = right
    if x1 == x2 and (y1 + y2) % p == 0:
        return None
    slope = ((3 * x1 * x1 + a) * pow(2 * y1, -1, p) if left == right else (y2 - y1) * pow(x2 - x1, -1, p)) % p
    x = (slope * slope - x1 - x2) % p
    return x, (slope * (x1 - x) - y1) % p


def multiply(scalar, point, p, a):
    result = None
    while scalar:
        if scalar & 1:
            result = add(result, point, p, a)
        point = add(point, point, p, a)
        scalar >>= 1
    return result


def icart(t, p, a, b):
    # ICAO 9303-11 Appendix B.2. This fixture arithmetic is not production code.
    alpha = -t * t % p
    denominator = a * (alpha + alpha * alpha) % p
    if not 0 < t < p or denominator == 0:
        raise ValueError('exceptional public fixture field input')
    x2 = -b * (1 + alpha + alpha * alpha) * pow(denominator, -1, p) % p
    x3 = alpha * x2 % p
    h2 = (pow(x2, 3, p) + a * x2 + b) % p
    power = pow(h2, p - 1 - (p + 1) // 4, p)
    result = (x2, power * h2 % p) if power * power * h2 % p == 1 else (x3, power * pow(t, 3, p) * h2 % p)
    x, y = result
    if (y * y - x * x * x - a * x - b) % p:
        raise ValueError('fixture point equation failed')
    return result


def frame(tag, value):
    tag = tag.to_bytes((tag.bit_length() + 7) // 8, 'big')
    length = len(value)
    encoded = bytes([length]) if length < 128 else bytes([128 + (length.bit_length() + 7) // 8]) + length.to_bytes((length.bit_length() + 7) // 8, 'big')
    return tag + encoded + value


def command(header, body, expected=False, extended_response=False):
    if len(body) > 255 or extended_response:
        return header + b'\0' + len(body).to_bytes(2, 'big') + body + (b'\0\0' if expected else b'')
    return header + bytes([len(body)]) + body + (b'\0' if expected else b'')


def ga(tag, value, last=False, extended_response=False):
    body = frame(0x7c, b'' if tag is None else frame(tag, value))
    return command(bytes([0 if last else 0x10, 0x86, 0, 0]), body, True, extended_response)


def reply(tag, value):
    return frame(0x7c, frame(tag, value)) + bytes.fromhex('9000')


def expand_des(key):
    if len(key) == 16:
        return key + key[:8]
    return key


def crypt(suite, key, data, iv=None, decrypt=False):
    key = expand_des(key) if suite == 0 else key
    algorithm = 'des-ede3' if suite == 0 else f'aes-{len(key) * 8}'
    mode = 'cbc' if iv is not None else 'ecb'
    args = ['openssl', 'enc', f'-{algorithm}-{mode}', '-d' if decrypt else '-e', '-nopad', '-K', key.hex()]
    if iv is not None:
        args.extend(['-iv', iv.hex()])
    return subprocess.run(args, input=data, check=True, capture_output=True).stdout


def padded(value, block):
    return value + b'\x80' + bytes((block - 1 - len(value)) % block)


def mac(suite, key, data):
    if suite:
        args = ['openssl', 'mac', '-macopt', f'cipher:AES-{len(key) * 8}-CBC', '-macopt', 'hexkey:' + key.hex(), 'CMAC']
        return bytes.fromhex(subprocess.run(args, input=data, check=True, capture_output=True).stdout.decode().strip())[:8]
    left, right = key[:8], key[8:16]
    cbc = crypt(0, left * 3, padded(data, 8), bytes(8))[-8:]
    return crypt(0, left * 3, crypt(0, right * 3, cbc, decrypt=True))


def kdf(secret, purpose, suite):
    digest = hashlib.new('sha1' if suite in (0, 1) else 'sha256', secret + purpose.to_bytes(4, 'big')).digest()
    length = {0: 16, 1: 16, 2: 24, 3: 32}[suite]
    key = digest[:length]
    if suite == 0:
        key = bytes((byte & 254) | int((byte & 254).bit_count() % 2 == 0) for byte in key)
        key = expand_des(key)
    return key


def integrated(suite, nonce, t, p):
    block = 8 if suite == 0 else 16
    key_width = {0: 16, 1: 16, 2: 24, 3: 32}[suite]
    key = crypt(suite, t, nonce, bytes(block))
    rounds = (p.bit_length() + 64 + len(nonce) * 8 - 1) // (len(nonce) * 8)
    output = b''
    for _ in range(rounds):
        previous = key[:key_width]
        key = crypt(suite, previous, C0[len(nonce)], bytes(block))
        output += crypt(suite, previous, C1[len(nonce)], bytes(block))
    return int.from_bytes(output, 'big') % p


def transcript(parameters, mapping, suite, nonce=None, t=None):
    domain, p, q, g, a, b = parameters
    ec = domain >= 8
    width = (p.bit_length() + 7) // 8
    scalar_width = (q.bit_length() + 7) // 8
    point = lambda n, base: multiply(n, base, p, a) if ec else pow(base, n, p)
    encode = lambda value: b'\x04' + value[0].to_bytes(width, 'big') + value[1].to_bytes(width, 'big') if ec else value.to_bytes((value.bit_length() + 7) // 8, 'big')
    branch = (6 if mapping == 'cam' else (2 if ec else 1) if mapping == 'gm' else (4 if ec else 3))
    oid = bytes.fromhex('04007f0007020204') + bytes([branch, suite + 1])
    nonce_length = 16 if suite in (0, 1) else 32
    if nonce is None:
        nonce = bytes(range(1, nonce_length + 1))
    static = kdf(b'123456', 3, suite)
    encrypted = crypt(suite, static, nonce, bytes(8 if suite == 0 else 16))
    if mapping == 'im':
        if t is None:
            t = bytes(range(160, 160 + {0: 16, 1: 16, 2: 24, 3: 32}[suite]))
        field = integrated(suite, nonce, t, p)
        mapped = icart(field, p, a, b) if ec else pow(field, (p - 1) // q, p)
        mapping_request = t
        mapping_response = b''
        entropy = [t.hex()]
    else:
        shared = point(6, g)
        mapped = add(point(int.from_bytes(nonce, 'big'), g), shared, p, a) if ec else pow(g, int.from_bytes(nonce, 'big'), p) * shared % p
        mapping_request = encode(point(2, g))
        mapping_response = encode(point(3, g))
        entropy = [(2).to_bytes(scalar_width, 'big').hex()]
    entropy.append((5).to_bytes(scalar_width, 'big').hex())
    local, peer, shared = point(5, mapped), point(7, mapped), point(35, mapped)
    secret = (shared[0] if ec else shared).to_bytes(width, 'big')
    encryption, authentication = kdf(secret, 1, suite), kdf(secret, 2, suite)
    token = lambda public: mac(suite, authentication, frame(0x7f49, frame(6, oid) + frame(0x86 if ec else 0x84, encode(public))))
    sent, expected = token(peer), token(local)
    auth_body = frame(0x86, expected)
    key_info = None
    if mapping == 'cam':
        ca = (3 * pow(11, -1, q) % q).to_bytes(scalar_width, 'big')
        iv = crypt(suite, encryption, b'\xff' * 16)
        encrypted_ca = crypt(suite, encryption, padded(ca, 16), iv)
        auth_body += frame(0x8a, encrypted_ca)
        algorithm = frame(0x30, frame(6, bytes.fromhex('04007f00070102')) + frame(2, bytes([domain])))
        spki = frame(0x30, algorithm + frame(3, b'\0' + encode(point(11, g))))
        key_info = frame(0x30, frame(6, bytes.fromhex('04007f000702020102')) + spki + frame(2, bytes([domain]))).hex()
    extended = width + 8 > 256
    commands = [command(bytes.fromhex('0022c1a4'), frame(0x80, oid) + bytes.fromhex('830102')), ga(None, b''), ga(0x81, mapping_request, extended_response=extended and mapping != 'im'), ga(0x83, encode(local), extended_response=extended), ga(0x85, sent, last=True)]
    responses = [bytes.fromhex('9000'), reply(0x80, encrypted), reply(0x82, mapping_response), reply(0x84, encode(peer)), frame(0x7c, auth_body) + bytes.fromhex('9000')]
    return dict(id=f'matrix_{domain}_{mapping}_{suite}', source_section='4.4; 9.4; 9.7; Appendix B', domain=domain, oid=oid.hex(), password_kind='can', password_fields=['123456'], static_key=static.hex(), entropy=entropy, commands=[value.hex() for value in commands], responses=[value.hex() for value in responses], encryption_key=encryption.hex(), authentication_key=authentication.hex(), static_chip_key_info=key_info)


def build():
    rows = []
    for params in parameters(include_legacy_im=True):
        domain = params[0]
        mappings = ('im',) if domain in (8, 9, 11) else ('gm', 'im', 'cam') if domain >= 12 else ('gm', 'im')
        for mapping in mappings:
            for suite in range(4):
                if mapping == 'cam' and suite == 0:
                    continue
                rows.append(transcript(params, mapping, suite))
    published = json.loads((ROOT / 'vectors/pace/icao_worked_examples.json').read_text())
    return dict(schema_version=1, data_class='public_synthetic_protocol_vectors', source=published['source'], source_sha256=published['source_sha256'], apdu_construction='Python integer and affine equations with OpenSSL symmetric primitives, fixed public fixture scalars, and a fixed public CAN.', cases=rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    result = build()
    if args.check:
        previous = json.loads(TARGET.read_text())
        if result != previous:
            raise ValueError('independent fixture mismatch')
    else:
        TARGET.write_text(json.dumps(result, indent=2) + '\n')
    print('PACE_VECTORS_VERIFIED' if args.check else 'PACE_VECTORS_WRITTEN', len(result['cases']))


if __name__ == '__main__':
    main()
