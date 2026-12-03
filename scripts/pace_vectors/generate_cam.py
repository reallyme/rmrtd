# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Refresh synthetic issuer-signed CAM fixtures; private fixture keys stay in memory."""
from __future__ import annotations

import hashlib
import importlib.util
import json

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from generate import ROOT, fields, frame, node, parameters

DEST = ROOT / 'vectors/pace'
SPEC = importlib.util.spec_from_file_location('cms_fixtures', ROOT / 'vectors/cms/build_fixtures.py')
if SPEC is None or SPEC.loader is None:
    raise RuntimeError('missing independent fixture certificate builder')
CMS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CMS)


def encode_fields(values):
    return b''.join(frame(tag, value) for tag, value in values)


def sign(content, key, certificate, root):
    content_type = CMS.CARD
    attributes = sorted([
        CMS.attr('1.2.840.113549.1.9.3', CMS.oid(content_type)),
        CMS.attr('1.2.840.113549.1.9.4', frame(4, hashlib.sha256(content).digest())),
    ])
    signature = key.sign(frame(49, b''.join(attributes)), ec.ECDSA(hashes.SHA256()))
    algorithm = CMS.alg('2.16.840.1.101.3.4.2.1')
    signer = CMS.seq(CMS.integer(1), CMS.seq(certificate.issuer.public_bytes(), CMS.integer(certificate.serial_number)), algorithm, frame(160, b''.join(attributes)), CMS.alg('1.2.840.10045.4.3.2'), frame(4, signature))
    certificates = sorted(cert.public_bytes(serialization.Encoding.DER) for cert in (certificate, root))
    signed = CMS.seq(CMS.integer(3), frame(49, algorithm), CMS.seq(CMS.oid(content_type), frame(160, frame(4, content))), frame(160, b''.join(certificates)), frame(49, signer))
    return CMS.seq(CMS.oid('1.2.840.113549.1.7.2'), frame(160, signed))


def key_info(row, kind):
    values = fields(node(bytes.fromhex(row['static_chip_key_info']))[1])
    spki = fields(values[1][1])
    if kind in ('named', 'explicit', 'wrong_cofactor', 'wrong_generator'):
        if kind == 'named':
            named = {12: '1.2.840.10045.3.1.7', 13: '1.3.36.3.3.2.8.1.1.7', 14: '1.3.36.3.3.2.8.1.1.9', 15: '1.3.132.0.34', 16: '1.3.36.3.3.2.8.1.1.11', 17: '1.3.36.3.3.2.8.1.1.13', 18: '1.3.132.0.35'}
            params = CMS.oid(named[row['domain']])
        else:
            domains = json.loads((ROOT / 'vectors/positive/security_standard_domains.json').read_text())['domains']
            algorithm = fields(node(bytes.fromhex(next(d for d in domains if d['id'] == row['domain'])['algorithm_hex']))[1])
            params = frame(*algorithm[1])
            if kind in ('wrong_cofactor', 'wrong_generator'):
                explicit = fields(node(params)[1])
                if kind == 'wrong_cofactor':
                    explicit[-1] = (2, b'\x02')
                else:
                    encoded = bytearray(explicit[3][1])
                    width = (len(encoded) - 1) // 2
                    modulus = next(p for identifier, p, *_ in parameters() if identifier == row['domain'])
                    encoded[1 + width:] = (modulus - int.from_bytes(encoded[1 + width:], 'big')).to_bytes(width, 'big')
                    explicit[3] = (4, bytes(encoded))
                params = frame(48, encode_fields(explicit))
        spki[0] = (48, CMS.oid('1.2.840.10045.2.1') + params)
    if kind == 'negated_key':
        encoded = bytearray(spki[1][1])
        width = (len(encoded) - 2) // 2
        modulus = next(p for identifier, p, *_ in parameters() if identifier == row['domain'])
        encoded[2 + width:] = (modulus - int.from_bytes(encoded[2 + width:], 'big')).to_bytes(width, 'big')
        spki[1] = (3, bytes(encoded))
    if kind == 'wrong_identifier':
        values[2] = (2, b'\x0c')
    if kind == 'wrong_domain':
        spki[0] = (48, CMS.oid('0.4.0.127.0.7.1.2') + CMS.integer(12))
    values[1] = (48, encode_fields(spki))
    return frame(48, encode_fields(values))


def main():
    root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    root = CMS.cert(root_key, 301, 'Synthetic PACE CSCA', 'Synthetic PACE CSCA', root_key, root_key.public_key(), True)
    key = ec.generate_private_key(ec.SECP256R1())
    certificate = CMS.cert(key, 302, 'Synthetic PACE DSC', 'Synthetic PACE CSCA', root_key, root_key.public_key())
    rows = json.loads((DEST / 'synthetic_transcripts.json').read_text())['cases']
    rows = [r for r in rows if r['static_chip_key_info'] is not None]
    rows += [r for r in json.loads((DEST / 'icao_worked_examples.json').read_text())['cases'] if r['static_chip_key_info'] is not None]
    result = []
    for row in rows:
        kinds = ['standardized', 'named', 'explicit']
        if row['id'] == 'matrix_13_cam_1':
            kinds += ['wrong_identifier', 'wrong_domain', 'negated_key', 'wrong_cofactor', 'wrong_generator', 'missing_pace', 'wrong_pace']
        for kind in kinds:
            oid = bytes.fromhex(row['oid'])
            if kind == 'wrong_pace':
                oid = oid[:-1] + b'\x03'
            pace = frame(48, frame(6, oid) + CMS.integer(2) + CMS.integer(row['domain']))
            entries = [key_info(row, kind)] + ([] if kind == 'missing_pace' else [pace])
            content = frame(49, b''.join(sorted(entries)))
            encoded = sign(content, key, certificate, root)
            document_binding = hashlib.sha256(content + certificate.public_bytes(serialization.Encoding.DER)).hexdigest()
            result.append(dict(id=row['id'] + '_' + kind, pace_case_id=row['id'], valid=kind in ('standardized', 'named', 'explicit'), document_binding=document_binding, cms=encoded.hex()))
    root_der = root.public_bytes(serialization.Encoding.DER)
    (DEST / 'cam_csca.der').write_bytes(root_der)
    (DEST / 'cam_signed_security.json').write_text(json.dumps(dict(schema_version=1, data_class='public_synthetic_issuer_evidence', at_unix_seconds=1783036800, root_sha256=hashlib.sha256(root_der).hexdigest(), cases=result), indent=2) + '\n')
    print('PACE_CAM_FIXTURES_WRITTEN', len(result))


if __name__ == '__main__':
    main()
