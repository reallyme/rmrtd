# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Refresh synthetic AA known answers independently of the Rust implementation.

RSA uses Python integer arithmetic, ECDSA uses the OpenSSL command line, and
CMS/certificates use Python cryptography. Private keys never enter the corpus.
Refreshing intentionally changes randomly generated public RSA/CMS fixtures.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import sys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa, utils

DEST = Path(__file__).resolve().parent
ROOT = DEST.parents[1]
spec = importlib.util.spec_from_file_location('cms_fixtures', ROOT/'vectors/cms/build_fixtures.py')
cms = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cms)
tlv, seq, integer, oid, alg = cms.tlv, cms.seq, cms.integer, cms.oid, cms.alg
NONCE = bytes.fromhex('f173589974bf40c6')
HASHES = {'sha1': b'\xbc', 'sha224': b'\x38\xcc', 'sha256': b'\x34\xcc', 'sha384': b'\x36\xcc', 'sha512': b'\x35\xcc'}
CURVES = [
    ('secp192r1',192,'1.2.840.10045.3.1.1'),
    ('brainpoolP192r1',192,'1.3.36.3.3.2.8.1.1.3'),
    ('secp224r1',224,'1.3.132.0.33'),
    ('brainpoolP224r1',224,'1.3.36.3.3.2.8.1.1.5'),
    ('prime256v1',256,'1.2.840.10045.3.1.7'),
    ('brainpoolP256r1',256,'1.3.36.3.3.2.8.1.1.7'),
    ('brainpoolP320r1',320,'1.3.36.3.3.2.8.1.1.9'),
    ('secp384r1',384,'1.3.132.0.34'),
    ('brainpoolP384r1',384,'1.3.36.3.3.2.8.1.1.11'),
    ('brainpoolP512r1',512,'1.3.36.3.3.2.8.1.1.13'),
    ('secp521r1',521,'1.3.132.0.35'),
]


def fields(raw):
    """Fixture-only DER framing, independent of product readers."""
    out = []
    while raw:
        n, start = raw[1], 2
        if n & 128:
            width = n & 127
            n = int.from_bytes(raw[2:2+width], 'big')
            start += width
        out.append((raw[0], raw[start:start+n]))
        raw = raw[start+n:]
    return out


def run(*args, data=None):
    return subprocess.run(['openssl', *args], input=data, check=True, capture_output=True).stdout


def aa_info(digest):
    code = {'sha1':1,'sha224':2,'sha256':3,'sha384':4,'sha512':5,'ripemd160':6}[digest]
    return tlv(0x6e, tlv(49, seq(oid('2.23.136.1.1.5'),integer(1),oid(f'0.4.0.127.0.7.1.1.4.1.{code}'))))


def rsa_cases(sizes=(1024,1536,1792,1848,2048,3072,4096,8192)):
    rows = []
    for bits in sizes:
        private = rsa.generate_private_key(public_exponent=65537,key_size=bits)
        numbers = private.private_numbers()
        n,d = numbers.public_numbers.n,numbers.d
        width = (bits+7)//8
        spki = private.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
        for digest,trailer in HASHES.items():
            size = hashlib.new(digest).digest_size
            # Select a signature above n/2, so B.4 actually exercises n-s.
            for seed in range(1000):
                m1 = hashlib.shake_256(f'{bits}:{digest}:{seed}'.encode()).digest(width-size-len(trailer)-1)
                representative = b'\x6a'+m1+hashlib.new(digest,m1+NONCE).digest()+trailer
                sig = pow(int.from_bytes(representative,'big'),d,n)
                if sig > n//2:
                    break
            else:
                raise ValueError('B.4 fixture search exhausted')
            for method,signature in [('b6',sig),('b4',n-sig)]:
                rows.append(dict(id=f'rsa_{bits}_{digest}_{method}',kind='rsa',bits=bits,digest=digest,
                    dg15=tlv(0x6f,spki).hex(),dg14=None,nonce=NONCE.hex(),signature=signature.to_bytes(width,'big').hex(),
                    representative=representative.hex(),valid=True,portable=True))
        if bits==2048:
            base = rows[-2]
            rep = bytes.fromhex(base['representative'])
            bad = [('header',b'\x4a'+rep[1:]),('padding_header',b'\x6b'+rep[1:]),
                   ('trailer',rep[:-2]+b'\x31\xcc'),('digest',rep[:-3]+bytes([rep[-3]^1])+rep[-2:]),
                   ('sha1_explicit',b'\x6a'+b'A'*(width-23)+hashlib.sha1(b'A'*(width-23)+NONCE).digest()+b'\x33\xcc'),
                   ('sha256_implicit',b'\x6a'+b'A'*(width-34)+hashlib.sha256(b'A'*(width-34)+NONCE).digest()+b'\xbc')]
            for name,encoded in bad:
                assert len(encoded)==width
                row = dict(base,id='rsa_invalid_'+name,valid=False,representative=encoded.hex(),signature=pow(int.from_bytes(encoded,'big'),d,n).to_bytes(width,'big').hex())
                rows.append(row)
    return rows


def ec_cases():
    rows=[]
    with tempfile.TemporaryDirectory(prefix='aa-public-fixtures-') as folder:
        path=Path(folder)/'synthetic.der'
        for curve,bits,identifier in CURVES:
            width=(bits+7)//8
            # Synthetic private scalar 1 is deliberately public fixture material.
            path.write_bytes(seq(integer(1),tlv(4,(1).to_bytes(width,'big')),tlv(160,oid(identifier))))
            spki=run('ec','-inform','DER','-in',str(path),'-pubout','-outform','DER')
            explicit=run('ec','-inform','DER','-in',str(path),'-pubout','-outform','DER','-param_enc','explicit')
            spki_fields=fields(fields(explicit)[0][1]);algorithm=fields(spki_fields[0][1]);parameters=fields(algorithm[1][1])
            assert parameters[-1]==(2,b'\x01')
            no_h=seq(seq(tlv(*algorithm[0]),seq(*(tlv(*field) for field in parameters[:-1]))),tlv(*spki_fields[1]))
            for digest in HASHES:
                if digest!='sha1' and hashlib.new(digest).digest_size*8>bits:
                    continue
                der=run('dgst','-'+digest,'-sign',str(path),'-keyform','DER',data=NONCE)
                r,s=utils.decode_dss_signature(der)
                signature=r.to_bytes(width,'big')+s.to_bytes(width,'big')
                portable=bits>=256 and digest not in ('sha1','sha224')
                for encoding,public in [('named',spki),('explicit',explicit),('no_cofactor',no_h)]:
                    rows.append(dict(id=f'ec_{curve}_{digest}_{encoding}',kind='ec',bits=bits,digest=digest,
                        dg15=tlv(0x6f,public).hex(),dg14=aa_info(digest).hex(),nonce=NONCE.hex(),signature=signature.hex(),
                        representative=der.hex(),valid=bits>=224 and digest!='sha1',portable=portable))
    return rows


def write_sod(rows):
    root_key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    dsc_key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    root=cms.cert(root_key,300,'Synthetic AA CSCA','Synthetic AA CSCA',root_key,root_key.public_key(),True)
    dsc=cms.cert(dsc_key,301,'Synthetic AA DSC','Synthetic AA CSCA',root_key,root_key.public_key())
    (DEST/'csca.der').write_bytes(root.public_bytes(serialization.Encoding.DER))
    original=cms.lds
    for name,selected in [('rsa',next(row for row in rows if row['id']=='rsa_2048_sha256_b4')),
                          ('ec',next(row for row in rows if row['id']=='ec_prime256v1_sha256_named'))]:
        groups=[(15,bytes.fromhex(selected['dg15']))]
        if selected['dg14']: groups.append((14,bytes.fromhex(selected['dg14'])))
        # LDS SecurityObject requires at least two entries, even if AA only uses DG15.
        groups.append((1,b'\x61\x00'))
        content=seq(integer(0),alg(cms.DIGESTS['sha256'][0]),seq(*(seq(integer(i),tlv(4,hashlib.sha256(raw).digest())) for i,raw in groups)))
        cms.lds=lambda *args:content
        (DEST/f'sod_{name}.der').write_bytes(tlv(0x77,cms.cms(dsc_key,dsc,root,'sod','sha256')))
    cms.lds=original


def main():
    rows=rsa_cases()+ec_cases()
    write_sod(rows)
    selected=next(row for row in rows if row['id']=='rsa_2048_sha256_b4')
    (DEST/'rsa_2048_dg15.der').write_bytes(bytes.fromhex(selected['dg15']))
    (DEST/'cases.json').write_text(json.dumps(dict(schema_version=1,data_class='public_synthetic_aa_vectors',cases=rows),indent=2)+'\n')
    subprocess.run([sys.executable,str(DEST/'generate_protected.py')],check=True)
    subprocess.run([sys.executable,str(DEST/'generate_ecdsa_edges.py')],check=True)
    names=['cases.json','csca.der','sod_rsa.der','sod_ec.der','rsa_2048_dg15.der','protected.json','ecdsa_edges.json','icao_appendix_f.json']
    (DEST/'sha256.json').write_text(json.dumps({name:hashlib.sha256((DEST/name).read_bytes()).hexdigest() for name in names},indent=2)+'\n')
    print('AA_PUBLIC_FIXTURES_WRITTEN',len(rows))


if __name__=='__main__':main()
