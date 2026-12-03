# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Independent ISO command encodings and OpenSSL protected transport fixtures."""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

DEST=Path(__file__).resolve().parent
ROOT=DEST.parents[1]
sys.path.insert(0,str(ROOT/'scripts/pace_vectors'))
import generate as crypto


def tlv(tag,value):
    length=len(value)
    size=bytes([length]) if length<128 else bytes([0x80+(length.bit_length()+7)//8])+length.to_bytes((length.bit_length()+7)//8,'big')
    return bytes([tag])+size+value


def apdu(header,data=b'',expected=None):
    extended=len(data)>255 or expected is not None and expected>256
    result=bytes.fromhex(header)
    if data:
        result+=(b'\0'+len(data).to_bytes(2,'big') if extended else bytes([len(data)]))+data
    if expected is not None:
        result+=(b'\0' if extended and not data else b'')+(expected%65536).to_bytes(2,'big') if extended else bytes([expected%256])
    return result


def fields(raw):
    if len(raw)==4:return raw,b'',b''
    if len(raw)==5:return raw[:4],b'',raw[4:]
    start=7 if raw[4]==0 else 5
    size=int.from_bytes(raw[5:7],'big') if start==7 else raw[4]
    return raw[:4],raw[start:start+size],raw[start+size:]


def seal(suite,enc,auth,counter,raw,ins=None):
    block=8 if suite==0 else 16
    ssc=counter.to_bytes(block,'big')
    iv=bytes(block) if suite==0 else crypto.crypt(suite,enc,ssc)
    if ins is None:
        header,data,expected=fields(raw)
        header=bytes([header[0]|12])+header[1:]
        if data:
            encrypted=crypto.crypt(suite,enc,crypto.padded(data,block),iv)
            body=tlv(0x85,encrypted) if header[1]&1 else tlv(0x87,b'\x01'+encrypted)
        else:body=b''
        body+=tlv(0x97,expected) if expected else b''
        message=ssc+crypto.padded(header,block)+body
    else:
        data,status=raw[:-2],raw[-2:]
        if data:
            encrypted=crypto.crypt(suite,enc,crypto.padded(data,block),iv)
            body=tlv(0x85,encrypted) if ins&1 else tlv(0x87,b'\x01'+encrypted)
        else:body=b''
        body+=tlv(0x99,status)
        message=ssc+body
    body+=tlv(0x8e,crypto.mac(suite,auth,crypto.padded(message,block) if suite else message))
    if ins is not None:return body+b'\x90\0'
    return header+bytes([len(body)])+body+b'\0'


def build():
    rows=[]
    for length in [0,1,127,128,255,256,4096,65535]:
        data=bytes((i*17+3)%256 for i in range(length))
        for expected in [None,1,255,256,257,32768,65535,65536]:
            rows.append(dict(id=f'n{length}_le{expected}',data=data.hex(),expected=expected,encoded=apdu('002a00be',data,expected).hex()))
    pace=json.loads((ROOT/'vectors/pace/synthetic_transcripts.json').read_text())['cases']
    protected=[]
    for suite in range(4):
        source=next(r for r in pace if r['domain']==12 and bytes.fromhex(r['oid'])[-1]==suite+1 and '_gm_' in r['id'])
        enc,auth=bytes.fromhex(source['encryption_key']),bytes.fromhex(source['authentication_key'])
        commands=[bytes.fromhex(v) for v in ['00a4040c07a0000002471001','00a4020c020101','00b0000008','00b10000045402800005','00b0000004','00b0000002','00c0000002','00b0000000','00c0000080','102a00be03010203','102a00be03040506','002a00be0107']]
        responses=[bytes.fromhex(v) for v in ['9000','9000','00112233445566779000','5303aabbcc6282','6c02','aabb6102','ccdd9000']]+[bytes(range(128))+b'\x61\0']+[bytes(range(128,256))+b'\x90\0']+[b'\x90\0']*3
        protected.append(dict(suite=suite,pace_id=source['id'],commands=[seal(suite,enc,auth,2*i+1,c).hex() for i,c in enumerate(commands)],responses=[seal(suite,enc,auth,2*i+2,r,commands[i][1]).hex() for i,r in enumerate(responses)],plain_commands=[c.hex() for c in commands],plain_responses=[r.hex() for r in responses]))
    return dict(schema_version=1,data_class='public_synthetic_card_io',encodings=rows,protected=protected)


def build_handoff():
    spec=importlib.util.spec_from_file_location('card_ca_vectors',ROOT/'vectors/chip_authentication/generate.py')
    ca=importlib.util.module_from_spec(spec);spec.loader.exec_module(ca)
    pace=next(r for r in json.loads((ROOT/'vectors/pace/synthetic_transcripts.json').read_text())['cases']if r['id']=='matrix_12_gm_1')
    key=next(r for r in json.loads((ROOT/'vectors/chip_authentication/cases.json').read_text())['cases']if r['id']=='d13_s1_named_ordinary')
    ta=next(r for r in json.loads((ROOT/'vectors/terminal_authentication/protected.json').read_text())['cases']if r['id']=='ec_d12_s3_ca13_s1_extended_bac_fillers')
    enc,auth=bytes.fromhex(pace['encryption_key']),bytes.fromhex(pace['authentication_key'])
    commands=[seal(1,enc,auth,1,bytes.fromhex('00a4040c07a0000002471001')).hex()]
    responses=[seal(1,enc,auth,2,b'\x90\0',0xa4).hex()]
    for index,raw in enumerate(ca.commands(key,'at','extended')):
        commands.append(seal(1,enc,auth,3+index*2,raw).hex())
        responses.append(seal(1,enc,auth,4+index*2,b'\x90\0'if raw[1]==0x22 else b'\x7c\0\x90\0',raw[1]).hex())
    enc,auth=bytes.fromhex(key['encryption']),bytes.fromhex(key['authentication'])
    commands.append(seal(1,enc,auth,1,bytes.fromhex('00b08e0001')).hex())
    responses.append(seal(1,enc,auth,2,b'\x6e\x90\0',0xb0).hex())
    commands.extend(ta['commands']);responses.extend(ta['responses'])
    counter=2+2*len(ta['commands'])
    for raw,response in [(bytes.fromhex('00a4020c02010e'),b'\x90\0'),(bytes.fromhex('00b0000008'),bytes.fromhex(key['dg14'])[:8]+b'\x90\0')]:
        counter+=1;commands.append(seal(1,enc,auth,counter,raw).hex())
        counter+=1;responses.append(seal(1,enc,auth,counter,response,raw[1]).hex())
    return dict(schema_version=1,data_class='public_synthetic_card_handoff',pace_id=pace['id'],commands=commands,responses=responses,ta_message=ta['message'],ta_signature=ta['signature'])


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check',action='store_true')
    args=parser.parse_args()
    outputs = {
        'cases.json': (json.dumps(build(), indent=2) + '\n').encode(),
        'handoff.json': (json.dumps(build_handoff(), indent=2) + '\n').encode(),
    }
    checksum=''.join(hashlib.sha256(raw).hexdigest()+'  '+name+'\n'for name,raw in outputs.items()).encode()
    outputs['SHA256SUMS']=checksum
    if args.check:
        if any((DEST/name).read_bytes()!=raw for name,raw in outputs.items()):raise SystemExit('CARD_IO_VECTOR_DRIFT')
        print('CARD_IO_VECTORS_MATCH')
    else:
        for name,raw in outputs.items():(DEST/name).write_bytes(raw)
        print('CARD_IO_VECTORS_WRITTEN')



if __name__=='__main__':main()
