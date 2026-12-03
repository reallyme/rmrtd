# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Retained synthetic CA vectors: Python integer math and OpenSSL encryption/MACs."""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
ROOT=Path(__file__).resolve().parents[2]
DEST=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'scripts/pace_vectors'))
import generate as group
spec=importlib.util.spec_from_file_location('ca_cms',ROOT/'vectors/cms/build_fixtures.py')
cms=importlib.util.module_from_spec(spec);spec.loader.exec_module(cms)
seq,integer,oid,tlv=cms.seq,cms.integer,cms.oid,cms.tlv
NAMED={12:'1.2.840.10045.3.1.7',13:'1.3.36.3.3.2.8.1.1.7',14:'1.3.36.3.3.2.8.1.1.9',15:'1.3.132.0.34',16:'1.3.36.3.3.2.8.1.1.11',17:'1.3.36.3.3.2.8.1.1.13',18:'1.3.132.0.35'}


def unsigned(n):return n.to_bytes(max(1,(n.bit_length()+7)//8),'big')
def octets(value,width):
    return b'\x04'+value[0].to_bytes(width,'big')+value[1].to_bytes(width,'big') if isinstance(value,tuple) else unsigned(value)
def public(n,g,p,a):return group.multiply(n,g,p,a) if isinstance(g,tuple) else pow(g,n,p)
def secret(value,width):return (value[0] if isinstance(value,tuple) else value).to_bytes(width,'big')
def kdf(shared,suite,purpose):
    digest=hashlib.sha1 if suite<2 else hashlib.sha256
    raw=digest(shared+purpose.to_bytes(4,'big')).digest()[:{0:16,1:16,2:24,3:32}[suite]]
    if suite==0:
        raw=bytes((b&254)|(1^((b&254).bit_count()&1))for b in raw)
        raw+=raw[:8]
    return raw

def apdu(header,data,le=False):
    extended=len(data)>255
    length=b'\0'+len(data).to_bytes(2,'big') if extended else bytes([len(data)])
    return bytes.fromhex(header)+length+data+(b'\x01\0' if extended else b'\0' if le else b'') if le else bytes.fromhex(header)+length+data

def commands(row,mode,wire):
    key=bytes.fromhex(row['terminal_public']);key_id=tlv(0x84,unsigned(row['key_id']))
    if mode=='kat':return [apdu('002241a6',tlv(0x91,key)+key_id)]
    result=[apdu('002241a4',tlv(0x80,bytes.fromhex(row['oid']))+key_id)]
    body=tlv(0x80,key)
    segments=[body] if wire=='extended' else [body[i:i+220]for i in range(0,len(body),220)]
    for i,part in enumerate(segments):result.append(apdu('00860000' if i==len(segments)-1 else '10860000',tlv(0x7c,part),True))
    return result

def seal(suite,enc,auth,counter,raw,response=False):
    block=8 if suite==0 else 16;ssc=counter.to_bytes(block,'big')
    iv=bytes(block) if suite==0 else group.crypt(suite,enc,ssc)
    if response:
        payload,status=raw[:-2],raw[-2:]
        body=tlv(0x87,b'\x01'+group.crypt(suite,enc,group.padded(payload,block),iv)) if payload else b''
        body+=tlv(0x99,status);message=ssc+body
    else:
        header=bytes([raw[0]|12])+raw[1:4]
        if len(raw)==5:payload,expected=b'',raw[4:]
        else:
            start=7 if raw[4]==0 else 5;size=int.from_bytes(raw[5:7],'big') if start==7 else raw[4]
            payload,expected=raw[start:start+size],raw[start+size:]
            # DO97 uses the semantic Le width: 0100 encodes short Le=256.
            if expected==b'\x01\0':expected=b'\0'
        body=tlv(0x87,b'\x01'+group.crypt(suite,enc,group.padded(payload,block),iv)) if payload else b''
        body+=tlv(0x97,expected) if expected else b''
        message=ssc+group.padded(header,block)+body
    tag=group.mac(suite,auth,group.padded(message,block) if suite else message)
    body+=tlv(0x8e,tag)
    if response:return body+b'\x90\0'
    return header+(b'\0'+len(body).to_bytes(2,'big')+body+b'\0\0' if len(body)>255 else bytes([len(body)])+body+b'\0')

def build():
    algorithms={row['id']:bytes.fromhex(row['algorithm_hex']) for row in json.loads((ROOT/'vectors/positive/security_standard_domains.json').read_text())['domains']}
    rows=[]
    for domain,p,q,g,a,b in group.parameters():
        width=(p.bit_length()+7)//8;scalar_width=(q.bit_length()+7)//8
        chip=public(3,g,p,a)
        leading=1
        while secret(public(3*leading,g,p,a),width)[0]!=0:leading+=1
        for variant,terminal in [('ordinary',2),('leading_zero',leading)]:
            pub=public(terminal,g,p,a);shared=secret(public(3*terminal,g,p,a),width)
            for suite in range(4):
                ca_oid=bytes.fromhex('04007f0007020203')+bytes([1 if domain<3 else 2,suite+1])
                for encoding in ['pkcs3','x942'] if domain<3 else ['named','explicit']:
                    algorithm=seq(oid('1.2.840.113549.1.3.1'),seq(integer(p),integer(g))) if encoding=='pkcs3' else seq(oid('1.2.840.10045.2.1'),oid(NAMED[domain])) if encoding=='named' else algorithms[domain]
                    bits=integer(chip) if domain<3 else octets(chip,width)
                    spki=seq(algorithm,tlv(3,b'\0'+bits))
                    key_id=7
                    info=seq(tlv(6,ca_oid),integer(1),integer(key_id))
                    key=seq(oid('0.4.0.127.0.7.2.2.1.'+('1'if domain<3 else'2')),spki,integer(key_id))
                    dg14=tlv(0x6e,tlv(0x31,b''.join(sorted([info,key]))))
                    row=dict(id=f'd{domain}_s{suite}_{encoding}_{variant}',domain=domain,suite=suite,key_id=key_id,oid=ca_oid.hex(),spki=spki.hex(),dg14=dg14.hex(),terminal_scalar=terminal.to_bytes(scalar_width,'big').hex(),terminal_public=octets(pub,width).hex(),shared_secret=shared.hex(),encryption=kdf(shared,suite,1).hex(),authentication=kdf(shared,suite,2).hex(),compressed=(pub[0].to_bytes(width,'big') if domain>=3 else hashlib.sha1(unsigned(pub)).digest()).hex())
                    rows.append(row)
    return dict(schema_version=1,data_class='public_synthetic_ca_vectors',cases=rows)

def protected(rows):
    result=[]
    for domain in (1,13):
        for suite in range(4):
            row=next(r for r in rows if r['id']==f'd{domain}_s{suite}_'+('pkcs3'if domain<3 else'named')+'_ordinary')
            for wire in ('extended','chained'):
                for mode in ('kat','at')if suite==0 else('at',):
                    if wire=='chained'and mode=='kat'and domain<3:continue
                    for old_suite in range(4):
                        enc=bytes.fromhex('1032547698badcfe0123456789abcdef1032547698badcfe') if old_suite==0 else b'\x10'*{1:16,2:24,3:32}[old_suite]
                        auth=bytes.fromhex('fedcba98765432100123456789abcdeffedcba9876543210') if old_suite==0 else b'\x20'*len(enc)
                        plain=commands(row,mode,wire)
                        replies=[b'\x90\0' if c[1]==0x22 else b'\x7c\0\x90\0'for c in plain]
                        result.append(dict(case_id=row['id'],old_suite=old_suite,mode=mode,wire=wire,old_encryption=enc.hex(),old_authentication=auth.hex(),commands=[seal(old_suite,enc,auth,2*i+1,c).hex()for i,c in enumerate(plain)],responses=[seal(old_suite,enc,auth,2*i+2,c,True).hex()for i,c in enumerate(replies)],confirmation=seal(suite,bytes.fromhex(row['encryption']),bytes.fromhex(row['authentication']),1,bytes.fromhex('00b08e0001')).hex(),confirmation_response=seal(suite,bytes.fromhex(row['encryption']),bytes.fromhex(row['authentication']),2,b'\x6e\x90\0',True).hex(),denied_responses=[seal(old_suite,enc,auth,2*i+2,b'\x69\x82',True).hex()for i in range(len(plain))],invalid_structure_responses=[seal(old_suite,enc,auth,2*i+2,b'\x7c\x01\x00\x90\0',True).hex()for i in range(len(plain))],old_key_confirmation=seal(old_suite,enc,auth,2,b'\x6e\x90\0',True).hex(),wrong_confirmation=seal(suite,bytes.fromhex(row['encryption']),bytes.fromhex(row['authentication']),2,b'\x6f\x90\0',True).hex(),short_confirmation=seal(suite,bytes.fromhex(row['encryption']),bytes.fromhex(row['authentication']),2,b'\x90\0',True).hex(),confirmation_denied=seal(suite,bytes.fromhex(row['encryption']),bytes.fromhex(row['authentication']),2,b'\x69\x82',True).hex()))
    return dict(schema_version=1,data_class='public_synthetic_ca_wire',cases=result)

def issuer(rows):
    root_key=rsa.generate_private_key(public_exponent=65537,key_size=2048);dsc_key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    root=cms.cert(root_key,400,'Synthetic CA CSCA','Synthetic CA CSCA',root_key,root_key.public_key(),True)
    dsc=cms.cert(dsc_key,401,'Synthetic CA DSC','Synthetic CA CSCA',root_key,root_key.public_key())
    (DEST/'csca.der').write_bytes(root.public_bytes(serialization.Encoding.DER))
    for domain in (1,13):
        row=next(r for r in rows if r['id']==f'd{domain}_s1_'+('pkcs3'if domain<3 else'named')+'_ordinary')
        content=seq(integer(0),cms.alg(cms.DIGESTS['sha256'][0]),seq(seq(integer(1),tlv(4,hashlib.sha256(b'\x61\0').digest())),seq(integer(14),tlv(4,hashlib.sha256(bytes.fromhex(row['dg14'])).digest()))))
        cms.lds=lambda *args:content
        (DEST/f'sod_d{domain}.der').write_bytes(tlv(0x77,cms.cms(dsc_key,dsc,root,'sod','sha256')))

def parameter_cases(rows):
    result=[]
    for domain,p,q,g,a,b in group.parameters():
        if domain>=3:continue
        row=next(r for r in rows if r['id']==f'd{domain}_s1_pkcs3_ordinary')
        y=pow(g,3,p);j=(p-1)//q
        forms=[('pkcs3_length',False,seq(integer(p),integer(g),integer(q.bit_length())),'accepted'),
               ('pkcs3_zero_length',False,seq(integer(p),integer(g),integer(0)),'metadata'),
               ('pkcs3_oversized_length',False,seq(integer(p),integer(g),integer(65536)),'metadata'),
               ('x942_cofactor',True,seq(integer(p),integer(g),integer(q),integer(j)),'accepted'),
               ('x942_wrong_cofactor',True,seq(integer(p),integer(g),integer(q),integer(j^1)),'domain'),
               ('x942_wrong_order',True,seq(integer(p),integer(g),integer(q^2)),'domain')]
        for name,x942,params,expected in forms:
            algorithm=seq(oid('1.2.840.10046.2.1'if x942 else'1.2.840.113549.1.3.1'),params)
            spki=seq(algorithm,tlv(3,b'\0'+integer(y)))
            info=seq(tlv(6,bytes.fromhex(row['oid'])),integer(1),integer(7))
            key=seq(oid('0.4.0.127.0.7.2.2.1.1'),spki,integer(7))
            result.append(dict(id=f'd{domain}_{name}',oid=row['oid'],dg14=tlv(0x6e,tlv(0x31,b''.join(sorted([info,key])))).hex(),expected=expected))
        standardized=seq(oid('0.4.0.127.0.7.1.2'),integer(domain))
        spki=seq(standardized,tlv(3,b'\0'+integer(y)))
        info=seq(tlv(6,bytes.fromhex(row['oid'])),integer(1),integer(7));key=seq(oid('0.4.0.127.0.7.2.2.1.1'),spki,integer(7))
        result.append(dict(id=f'd{domain}_non_spki_algorithm',oid=row['oid'],dg14=tlv(0x6e,tlv(0x31,b''.join(sorted([info,key])))).hex(),expected='key'))

    domains=json.loads((ROOT/'vectors/positive/security_standard_domains.json').read_text())['domains']
    for domain in domains:
        if domain['id']not in (8,9,10,11):continue
        algorithm=bytes.fromhex(domain['algorithm_hex']);params=group.fields(group.fields(group.node(algorithm)[1])[1][1]);generator=params[3][1]
        spki=seq(algorithm,tlv(3,b'\0'+generator));ca_oid=bytes.fromhex('04007f00070202030202')
        info=seq(tlv(6,ca_oid),integer(1),integer(7));key=seq(oid('0.4.0.127.0.7.2.2.1.2'),spki,integer(7))
        result.append(dict(id=f"unsupported_d{domain['id']}",oid=ca_oid.hex(),dg14=tlv(0x6e,tlv(0x31,b''.join(sorted([info,key])))).hex(),expected='domain'))
    return dict(schema_version=1,data_class='public_synthetic_ca_parameters',cases=result)


def negated_ephemerals():
    rows=[]
    for domain,p,q,g,a,b in group.parameters():
        if domain<3:continue
        width=(p.bit_length()+7)//8;scalar_width=(q.bit_length()+7)//8
        left=public(2,g,p,a);right=public(q-2,g,p,a)
        assert left[0]==right[0]and left!=right
        rows.append(dict(domain=domain,scalar=(2).to_bytes(scalar_width,'big').hex(),negative_scalar=(q-2).to_bytes(scalar_width,'big').hex(),public=octets(left,width).hex(),negative_public=octets(right,width).hex(),compressed=left[0].to_bytes(width,'big').hex(),shared=secret(public(6,g,p,a),width).hex()))
    return dict(schema_version=1,data_class='public_synthetic_ca_sign_equivalence',cases=rows)


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--check',action='store_true');args=parser.parse_args()
    corpus=build();wire=protected(corpus['cases'])
    for name,value in [('cases.json',corpus),('protected.json',wire),('parameter_cases.json',parameter_cases(corpus['cases'])),('negated_ephemerals.json',negated_ephemerals())]:
        p=DEST/name
        if args.check:
            if json.loads(p.read_text())!=value:raise ValueError('CA fixture mismatch')
        else:p.write_text(json.dumps(value,indent=2)+'\n')
    if not args.check:
        issuer(corpus['cases'])
        (DEST/'dg14_ec.der').write_bytes(bytes.fromhex(next(r for r in corpus['cases']if r['id']=='d13_s1_named_ordinary')['dg14']))
        names=['cases.json','protected.json','parameter_cases.json','negated_ephemerals.json','csca.der','sod_d1.der','sod_d13.der','dg14_ec.der']
        (DEST/'SHA256SUMS').write_text(''.join(hashlib.sha256((DEST/n).read_bytes()).hexdigest()+'  '+n+'\n'for n in names))
    print('CA_VECTORS_VERIFIED'if args.check else'CA_VECTORS_WRITTEN',len(corpus['cases']),len(wire['cases']))
if __name__=='__main__':main()
