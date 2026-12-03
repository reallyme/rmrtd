# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Independent synthetic CVC/TA fixtures; all private test values are public."""
from __future__ import annotations
import argparse
import functools
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils

DEST=Path(__file__).resolve().parent
ROOT=DEST.parents[1]
spec=importlib.util.spec_from_file_location('ta_ca',ROOT/'vectors/chip_authentication/generate.py')
ca=importlib.util.module_from_spec(spec);spec.loader.exec_module(ca)
# Only public fixture inputs enter these caches. Identical OpenSSL computations
# recur across the suite/wire matrix and need not start another process.
ca.group.crypt=functools.lru_cache(maxsize=8192)(ca.group.crypt)
ca.group.mac=functools.lru_cache(maxsize=8192)(ca.group.mac)
unsigned=ca.unsigned
PARAMETERS={row[0]:row[1:]for row in ca.group.parameters()}
HASHES={1:hashes.SHA1,224:hashes.SHA224,256:hashes.SHA256,384:hashes.SHA384,512:hashes.SHA512}
CURVES={12:ec.SECP256R1,13:ec.BrainpoolP256R1,15:ec.SECP384R1,16:ec.BrainpoolP384R1,17:ec.BrainpoolP512R1,18:ec.SECP521R1}
AUTH_OID=bytes.fromhex('04007f000703010201')
ROOT_REF=b'DEROOT00001'
DV_REF=b'DEDV00001'
IS_REF=b'DEIS00001'


def algorithm(family,suite):return bytes.fromhex('04007f0007020202')+bytes([family,suite])
def tlv(tag,value):return tag.to_bytes((tag.bit_length()+7)//8,'big')+ca.tlv(0,value)[1:]
def digest(oid):return {1:{1:1,2:256,3:1,4:256,5:512,6:512},2:{1:1,2:224,3:256,4:384,5:512}}[oid[-2]][oid[-1]]
def date(text):return bytes(int(c)for c in text)
def point(domain,scalar):
    p,q,g,a,b=PARAMETERS[domain]
    return ca.octets(ca.public(scalar,g,p,a),(p.bit_length()+7)//8)
def eckey(domain,scalar):
    if domain in CURVES:return ec.derive_private_key(scalar,CURVES[domain]())
    if domain==14:return scalar
    raise ValueError('FIXTURE_CURVE_UNAVAILABLE')
def rsa_keys():
    result={}
    for row in json.loads((DEST/'rsa_parameters.json').read_text())['keys']:
        p,q=int(row['p'],16),int(row['q'],16);e=65537;d=pow(e,-1,(p-1)*(q-1))
        result[row['bits']]=rsa.RSAPrivateNumbers(p,q,d,d%(p-1),d%(q-1),pow(q,-1,p),rsa.RSAPublicNumbers(e,p*q)).private_key()
    return result
def key_template(oid,key,domain=None,scalar=1,full=False,cofactor=True):
    fields=tlv(6,oid)
    if domain is None:
        numbers=key.public_key().public_numbers()
        return tlv(0x7f49,fields+tlv(0x81,unsigned(numbers.n))+tlv(0x82,unsigned(numbers.e)))
    p,q,g,a,b=PARAMETERS[domain]
    if full:
        fields+=b''.join(tlv(tag,unsigned(value)if not isinstance(value,tuple)else ca.octets(value,(p.bit_length()+7)//8))for tag,value in [(0x81,p),(0x82,a),(0x83,b),(0x84,g),(0x85,q)])
    fields+=tlv(0x86,point(domain,scalar))
    if full and cofactor:fields+=tlv(0x87,b'\x01')
    return tlv(0x7f49,fields)
def body(issuer,holder,key,role,rights=3,start='240101',end='280101',authorization_oid=AUTH_OID):
    return tlv(0x7f4e,tlv(0x5f29,b'\0')+tlv(0x42,issuer)+key+tlv(0x5f20,holder)+tlv(0x7f4c,tlv(6,authorization_oid)+tlv(0x53,bytes([role|rights])))+tlv(0x5f25,date(start))+tlv(0x5f24,date(end)))
def mgf(seed,size,hash_name):
    return b''.join(hashlib.new(hash_name,seed+i.to_bytes(4,'big')).digest()for i in range((size+hashlib.new(hash_name).digest_size-1)//hashlib.new(hash_name).digest_size))[:size]
def sign(key,oid,message,domain=None):
    hash_id=digest(oid);hash_algorithm=HASHES[hash_id]();hash_name='sha1'if hash_id==1 else f'sha{hash_id}'
    if domain is not None:
        if domain==14:
            p,q,g,a,b=PARAMETERS[domain];width=(p.bit_length()+7)//8
            z=int.from_bytes(hashlib.new(hash_name,message).digest(),'big')
            if hash_algorithm.digest_size*8>q.bit_length():z>>=hash_algorithm.digest_size*8-q.bit_length()
            nonce=int.from_bytes(hashlib.sha512(b'public P320 nonce'+unsigned(key)+message).digest(),'big')%(q-1)+1
            r=ca.public(nonce,g,p,a)[0]%q;s=pow(nonce,-1,q)*(z+r*key)%q
            if not r or not s:raise ValueError('FIXTURE_SCALAR_ZERO')
            encoded=utils.encode_dss_signature(r,s)
            spki=ca.seq(ca.seq(ca.oid('1.2.840.10045.2.1'),ca.oid(ca.NAMED[domain])),tlv(3,b'\0'+point(domain,key)))
            with tempfile.TemporaryDirectory(prefix='rmrtd-ta-vector-')as directory:
                path=Path(directory);(path/'public.der').write_bytes(spki);(path/'signature.der').write_bytes(encoded)
                subprocess.run(['openssl','dgst','-'+hash_name,'-verify',str(path/'public.der'),'-keyform','DER','-signature',str(path/'signature.der')],input=message,stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True)
            return r.to_bytes(width,'big')+s.to_bytes(width,'big')
        signature=key.sign(message,ec.ECDSA(hash_algorithm,deterministic_signing=True))
        key.public_key().verify(signature,message,ec.ECDSA(hash_algorithm))
        r,s=utils.decode_dss_signature(signature);width=(PARAMETERS[domain][0].bit_length()+7)//8
        return r.to_bytes(width,'big')+s.to_bytes(width,'big')
    if oid[-1]in (1,2,5):return key.sign(message,padding.PKCS1v15(),hash_algorithm)
    # RFC 8017 9.1.1, using a reproducible public synthetic salt. OpenSSL
    # independently verifies every resulting complete RSA-PSS signature.
    salt=hashlib.shake_256(b'public TA fixture salt'+message).digest(hash_algorithm.digest_size)
    h=hashlib.new(hash_name,b'\0'*8+hashlib.new(hash_name,message).digest()+salt).digest()
    numbers=key.private_numbers();bits=numbers.public_numbers.n.bit_length()-1;width=(bits+7)//8
    db=b'\0'*(width-len(h)-len(salt)-2)+b'\x01'+salt
    masked=bytearray(a^b for a,b in zip(db,mgf(h,len(db),hash_name),strict=True));masked[0]&=255>>(8*width-bits)
    em=bytes(masked)+h+b'\xbc'
    signature=pow(int.from_bytes(em,'big'),numbers.d,numbers.public_numbers.n).to_bytes(key.key_size//8,'big')
    key.public_key().verify(signature,message,padding.PSS(mgf=padding.MGF1(hash_algorithm),salt_length=len(salt)),hash_algorithm)
    return signature
def certificate(body_data,key,issuer_oid,domain=None):return tlv(0x7f21,body_data+tlv(0x5f37,sign(key,issuer_oid,body_data,domain)))
def chain(name,domain=12,suite=3,rights=(3,3,3),roles=(0xc0,0x80,0),rkey=None,oids=None,starts=('200101','240101','250101'),ends=('300101','280101','270101'),refs=(ROOT_REF,DV_REF,IS_REF)):
    oids=oids or [algorithm(2 if domain is not None else 1,suite)]*3
    keys=[eckey(domain,i)for i in (1,2,3)]if domain is not None else[rkey]*3
    templates=[key_template(oids[i],keys[i],domain,i+1,i==0)for i in range(3)]
    root_ref,dv_ref,is_ref=refs
    bodies=[body(root_ref,root_ref,templates[0],roles[0],rights[0],starts[0],ends[0]),body(root_ref,dv_ref,templates[1],roles[1],rights[1],starts[1],ends[1]),body(dv_ref,is_ref,templates[2],roles[2],rights[2],starts[2],ends[2])]
    certs=[certificate(bodies[i],keys[max(0,i-1)],oids[max(0,i-1)],domain)for i in range(3)]
    return dict(id=name,domain=domain,algorithm=oids[-1].hex(),root=certs[0].hex(),chain=[c.hex()for c in certs[1:]],rights=rights[0]&rights[1]&rights[2],legacy=domain is None and suite not in(4,6),bodies=[b.hex()for b in bodies])
def build():
    keys=rsa_keys();rows=[]
    for domain in (12,13,14,15,16,17):
        for suite in (3,4,5):rows.append(chain(f'ec_d{domain}_s{suite}',domain,suite))
    for bits,key in keys.items():
        for suite in range(1,7):
            if bits==1024 and suite==6:continue
            row=chain(f'rsa_{bits}_s{suite}',None,suite,rkey=key);row['legacy']=bits<2048 or suite in(1,3);rows.append(row)
    rows.append(chain('ec_algorithm_rollover',oids=[algorithm(2,i)for i in (3,4,5)]))
    rows.append(chain('rsa_algorithm_rollover',None,2,rkey=keys[2048],oids=[algorithm(1,i)for i in (2,4,6)]))
    for rights in ((1,3,3),(3,2,3),(3,3,0),(0,3,3)):
        rows.append(chain('rights_'+''.join(map(str,rights)),rights=rights))
    rows.append(chain('foreign_dv',roles=(0xc0,0x40,0)))
    rows.append(chain('icao_sequence_prefix',refs=(b'DEROOTDE001',b'DEDVDE001',b'DEISDE001')))
    for bits,suite in((2048,4),(3072,6)):
        rows.append(chain(f'icao_rsa_{bits}_pss',None,suite,rkey=keys[bits],refs=(b'DEROOTDE001',b'DEDVDE001',b'DEISDE001')))
    for name,suite in [('ec_sha224',2),('ec_sha1',1)]:
        row=chain(name,suite=suite);row['legacy']=suite==1;rows.append(row)
    for new_domain,full in [(12,False),(15,True)]:
        oid=algorithm(2,3);new_oid=algorithm(2,4);old=eckey(12,1);new=eckey(new_domain,4)
        link_ref=b'DEROOT00002'
        root_body=body(ROOT_REF,ROOT_REF,key_template(oid,old,12,1,True),0xc0,start='200101',end='230101')
        link_body=body(ROOT_REF,link_ref,key_template(new_oid,new,new_domain,4,full),0xc0,start='220101',end='300101')
        dv_body=body(link_ref,DV_REF,key_template(oid,eckey(new_domain,2),new_domain,2),0x80)
        is_body=body(DV_REF,IS_REF,key_template(oid,eckey(new_domain,3),new_domain,3),0,start='250101',end='270101')
        rows.append(dict(id=f'link_d{new_domain}',domain=new_domain,algorithm=oid.hex(),root=certificate(root_body,old,oid,12).hex(),chain=[certificate(link_body,old,oid,12).hex(),certificate(dv_body,new,new_oid,new_domain).hex(),certificate(is_body,eckey(new_domain,2),oid,new_domain).hex()],rights=3,legacy=False,bodies=[b.hex()for b in (root_body,link_body,dv_body,is_body)]))
    rows.extend([linked_chain('expired_link_bridge',12,[(12,'210101','230101'),(12,'220101','300101')]),linked_chain('maximum_chain',12,[(12,f'{year:02d}0101','300101')for year in range(21,27)]),linked_chain('ec_to_rsa_link',12,[(None,'220101','300101')]),linked_chain('rsa_to_ec_link',None,[(15,'220101','300101')])])
    return dict(schema_version=1,data_class='public_synthetic_cvc',cases=rows)
def linked_chain(name,root_domain,transitions):
    rsa_key=rsa_keys()[2048]
    get_key=lambda domain,scalar:eckey(domain,scalar)if domain is not None else rsa_key
    get_oid=lambda domain:algorithm(2,3)if domain is not None else algorithm(1,4)
    issuer_domain=root_domain;issuer_key=get_key(root_domain,1);issuer_oid=get_oid(root_domain);issuer_ref=ROOT_REF
    root_body=body(ROOT_REF,ROOT_REF,key_template(issuer_oid,issuer_key,root_domain,1,True),0xc0,start='200101',end='220101')
    root=certificate(root_body,issuer_key,issuer_oid,issuer_domain);certs=[];bodies=[root_body]
    for index,(domain,start,end)in enumerate(transitions):
        scalar=index+4;key=get_key(domain,scalar);oid=get_oid(domain);holder=f'DEROOT{index+2:05d}'.encode()
        current=body(issuer_ref,holder,key_template(oid,key,domain,scalar,True),0xc0,start=start,end=end)
        certs.append(certificate(current,issuer_key,issuer_oid,issuer_domain));bodies.append(current)
        issuer_domain,issuer_key,issuer_oid,issuer_ref=domain,key,oid,holder
    for holder,scalar,role in[(DV_REF,2,0x80),(IS_REF,3,0)]:
        key=get_key(issuer_domain,scalar);oid=get_oid(issuer_domain)
        current=body(issuer_ref,holder,key_template(oid,key,issuer_domain,scalar),role,start='260101',end='280101')
        certs.append(certificate(current,issuer_key,issuer_oid,issuer_domain));bodies.append(current)
        issuer_key,issuer_oid,issuer_ref=key,oid,holder
    return dict(id=name,domain=issuer_domain,algorithm=issuer_oid.hex(),root=root.hex(),chain=[c.hex()for c in certs],rights=3,legacy=False,bodies=[b.hex()for b in bodies])
def fields(raw):
    result=[]
    while raw:
        start=raw[0];width=1
        if start&31==31:
            while raw[width]&128:width+=1
            width+=1
        tag=int.from_bytes(raw[:width],'big');length=raw[width];offset=width+1
        if length&128:
            count=length&127;length=int.from_bytes(raw[offset:offset+count],'big');offset+=count
        value=raw[offset:offset+length];result.append((tag,value));raw=raw[offset+length:]
    return result
def chain_edges(retained):
    base=retained[0]
    oid=algorithm(2,3);keys=[eckey(12,i)for i in (1,2,3)];rows=[]
    def edited(name,index,objects,reason,original=base,legacy=False):
        row=dict(id=name,root=original['root'],chain=original['chain'].copy(),reason=reason,legacy=legacy)
        altered=tlv(0x7f4e,b''.join(tlv(t,v)for t,v in objects))
        signer=keys[index]if original['domain']is not None else rsa_keys()[2048]
        issuer_oid=oid if original['domain']is not None else algorithm(1,2)
        row['chain'][index]=certificate(altered,signer,issuer_oid,original['domain']).hex();rows.append(row)
    def edit(name,index,tag,value,reason,original=base,legacy=False):
        raw=bytes.fromhex(original['chain'][index]);objects=fields(fields(fields(raw)[0][1])[0][1])
        if tag not in dict(objects):objects.append((tag,value))
        else:objects=[(t,value if t==tag else v)for t,v in objects]
        edited(name,index,objects,reason,original,legacy)
    edit('wrong_authority',0,0x42,b'DEOTHER00001','Chain')
    edit('duplicate_holder',1,0x5f20,DV_REF,'Duplicate')
    edit('direct_terminal',0,0x7f4c,tlv(6,AUTH_OID)+tlv(0x53,b'\x03'),'Role')
    edit('role_escalation',1,0x7f4c,tlv(6,AUTH_OID)+tlv(0x53,b'\xc3'),'Role')
    edit('reserved_right',1,0x7f4c,tlv(6,AUTH_OID)+tlv(0x53,b'\x07'),'Authorization')
    edit('wrong_terminal_type',1,0x7f4c,tlv(6,AUTH_OID[:-1]+b'\x02')+tlv(0x53,b'\x03'),'Authorization')
    edit('expired_terminal',1,0x5f24,date('250101'),'Validity')
    edit('future_terminal',1,0x5f25,date('270101'),'Validity')
    edit('expired_dv',0,0x5f24,date('250101'),'Validity')
    edit('invalid_leap_day',1,0x5f25,date('250229'),'Date')
    edit('packed_bcd',1,0x5f25,bytes.fromhex('250101000000'),'Date')
    edit('bad_sequence',1,0x5f20,b'DEIS0000a','Reference')
    edit('bad_mnemonic_control',1,0x5f20,b'DE\x8000001','Reference')
    edit('nonzero_profile',1,0x5f29,b'\x01','Profile')
    edit('dv_full_domain',0,0x7f49,fields(key_template(oid,keys[1],12,2,True))[0][1],'Domain')
    edit('unsupported_algorithm',1,0x7f49,fields(key_template(oid[:-1]+b'\x09',keys[2],12,3))[0][1],'Algorithm')
    template=fields(key_template(oid,keys[1],12,2))[0][1]
    for name,point_value in [('off_curve_point',b'\x04'+bytes(64)),('short_point',point(12,2)[:-1]),('compressed_point',b'\x02'+point(12,2)[1:33])]:
        edit(name,0,0x7f49,b''.join(tlv(t,point_value if t==0x86 else v)for t,v in fields(template)),'PublicKey')
    edit('unsupported_extension',1,0x65,b'','Unsupported')
    objects=fields(fields(fields(bytes.fromhex(base['chain'][0]))[0][1])[0][1])
    edited('reordered_body',0,objects[::-1],'Structure')
    edited('duplicate_authority',0,objects[:2]+[objects[1]]+objects[2:],'Structure')
    rsa_base=next(r for r in retained if r['id']=='rsa_2048_s2');rsa_template=fields(key_template(algorithm(1,2),rsa_keys()[2048]))[0][1]
    values=dict(fields(rsa_template))
    for name,tag,value in [('even_modulus',0x81,values[0x81][:-1]+bytes([values[0x81][-1]&254])),('zero_exponent',0x82,b'\0'),('even_exponent',0x82,b'\x02'),('leading_modulus',0x81,b'\0'+values[0x81]),('leading_exponent',0x82,b'\0'+values[0x82])]:
        edit(name,1,0x7f49,b''.join(tlv(t,value if t==tag else v)for t,v in fields(rsa_template)),'PublicKey',rsa_base)
    edit('pss_hash_salt_too_large',1,0x7f49,fields(key_template(algorithm(1,6),rsa_keys()[1024]))[0][1],'Policy',rsa_base,True)
    for name,which in [('bad_dv_signature',0),('bad_terminal_signature',1)]:
        row=dict(id=name,root=base['root'],chain=base['chain'].copy(),reason='Signature',legacy=False)
        raw=bytearray.fromhex(row['chain'][which]);raw[-1]^=1;row['chain'][which]=raw.hex();rows.append(row)
    rows.append(dict(id='reversed_chain',root=base['root'],chain=base['chain'][::-1],reason='Chain',legacy=False))
    return dict(schema_version=1,cases=rows)
def cvca():
    result=[]
    for name,current,previous in [('current',ROOT_REF,None),('previous',ROOT_REF,b'DEROOT00000'),('maximum',b'DE12345678900001',b'DE12345678900000'),('latin1',b'DE\xe400001',None),('empty_mnemonic',b'DE00001',None)]:
        data=tlv(0x42,current)+(tlv(0x42,previous)if previous else b'');data+=bytes(36-len(data))
        result.append(dict(id=name,encoded=data.hex(),current=current.hex(),previous=previous.hex()if previous else None))
    return dict(schema_version=1,cases=result)
def command(header,data,mode):
    parts=[data]if mode!='chained'else[data[i:i+220]for i in range(0,len(data),220)]
    if mode=='short'and len(data)>220:raise ValueError('TA_SHORT_CAPABILITY')
    return [ca.apdu(('10'if i+1<len(parts)else'00')+header,part)for i,part in enumerate(parts)]
def plain_plan(row,mode):
    result=[]
    for raw in row['chain']:
        upload=fields(bytes.fromhex(raw))[0][1];objects=fields(fields(upload)[0][1]);authority=dict(objects)[0x42]
        result+=command('2281b6',tlv(0x83,authority),mode)
        result+=command('2a00be',upload,mode)
    holder=dict(fields(fields(fields(bytes.fromhex(row['chain'][-1]))[0][1])[0][1]))[0x5f20]
    return result+command('2281a4',tlv(0x83,holder),mode)
def check_digit(number):
    value=lambda b:0 if b==60 else b-48 if 48<=b<=57 else b-55
    return bytes([48+sum(value(b)*[7,3,1][i%3]for i,b in enumerate(number))%10])
def identifiers():
    result=[]
    for name,number in [('bac_fillers',b'L898902C<'),('bac_extended',b'ABC12345678901234')]:
        result.append(dict(id=name,kind='bac',document_number=number.decode(),pace_case=None,identifier=(number+check_digit(number)).hex()))
    pace=json.loads((ROOT/'vectors/pace/synthetic_transcripts.json').read_text())['cases']
    for domain in PARAMETERS:
        row=next(r for r in pace if r['domain']==domain and r['oid'].endswith('02'))
        public=fields(fields(bytes.fromhex(row['responses'][3])[:-2])[0][1])[0][1]
        width=(PARAMETERS[domain][0].bit_length()+7)//8
        compressed=public[1:1+width]if domain>=12 else hashlib.sha1(public.lstrip(b'\0')).digest()
        result.append(dict(id=f'pace_d{domain}',kind='pace',document_number=None,pace_case=row['id'],identifier=compressed.hex()))
    return result
def protected(rows):
    agreements=json.loads((ROOT/'vectors/chip_authentication/cases.json').read_text())['cases'];result=[];identities=identifiers();keys=rsa_keys()
    selected=['ec_d12_s3','ec_d14_s3','ec_d17_s5','rsa_2048_s4','rsa_3072_s5','rsa_3072_s6']
    requests=[(name,ca_domain,suite,mode,identities[0])for name in selected for ca_domain in(1,13)for suite in range(4)for mode in('extended','chained')]
    requests+=[('ec_d12_s3',13,1,'short',identities[0])]
    requests+=[('ec_d12_s3',13,1,'extended',identity)for identity in identities[1:]]
    requests+=[(name,13,1,'extended',identities[0])for name in('ec_sha224','ec_sha1')]
    requests+=[(name,13,1,'extended',identities[0])for name in('expired_link_bridge','maximum_chain','ec_to_rsa_link','rsa_to_ec_link')]
    challenge=bytes.fromhex('0102030405060708')
    for name,ca_domain,suite,mode,identity in requests:
        row=next(r for r in rows if r['id']==name)
        agreement=next(r for r in agreements if r['id']==f'd{ca_domain}_s{suite}_'+('pkcs3'if ca_domain<3 else'named')+'_ordinary')
        enc,auth=bytes.fromhex(agreement['encryption']),bytes.fromhex(agreement['authentication'])
        message=bytes.fromhex(identity['identifier'])+challenge+bytes.fromhex(agreement['compressed'])
        key=eckey(row['domain'],3)if row['domain']is not None else keys[3072 if '3072'in name else 2048]
        signature=sign(key,bytes.fromhex(row['algorithm']),message,row['domain'])
        plan=plain_plan(row,mode);commands=plan+[bytes.fromhex('0084000008')]+command('820000',signature,mode)
        responses=[challenge+b'\x90\0'if c[1]==0x84 else b'\x90\0'for c in commands]
        result.append(dict(id=f'{name}_ca{ca_domain}_s{suite}_{mode}_{identity["id"]}',chain_case=name,ca_case=agreement['id'],wire=mode,provider='host'if name in('ec_sha224','ec_sha1')else'portable',identity=identity['id'],challenge=challenge.hex(),message=message.hex(),signature=signature.hex(),plain_commands=[c.hex()for c in commands],commands=[ca.seal(suite,enc,auth,3+2*i,c).hex()for i,c in enumerate(commands)],responses=[ca.seal(suite,enc,auth,4+2*i,r,True).hex()for i,r in enumerate(responses)],denied=[ca.seal(suite,enc,auth,4+2*i,b'\x69\x82',True).hex()for i in range(len(commands))],extra_data=[ca.seal(suite,enc,auth,4+2*i,(challenge+b'\x01'if c[1]==0x84 else b'\x01')+b'\x90\0',True).hex()for i,c in enumerate(commands)],short_challenge=ca.seal(suite,enc,auth,4+2*len(plan),challenge[:-1]+b'\x90\0',True).hex()))
    return dict(schema_version=1,data_class='public_synthetic_ta_wire',identifiers=identities,cases=result)
def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--check',action='store_true');parser.add_argument('--component',choices=('all','cvc','wire'),default='all');args=parser.parse_args()
    cases=build();products={};binary={}
    if args.component in('all','cvc'):
        products.update({'cases.json':cases,'cvca.json':cvca(),'chain_edges.json':chain_edges(cases['cases'])})
        base=cases['cases'][0]
        binary.update({'cvc_ec_root.der':bytes.fromhex(base['root']),'cvc_ec_dv.der':bytes.fromhex(base['chain'][0]),'cvc_ec_is.der':bytes.fromhex(base['chain'][1])})
    if args.component in('all','wire'):
        products['protected.json']=protected(cases['cases'])
        row=next(r for r in products['protected.json']['cases']if r['id']=='ec_d12_s3_ca13_s1_extended_bac_fillers')
        previous=next(r for r in json.loads((ROOT/'vectors/chip_authentication/protected.json').read_text())['cases']if r['case_id']==row['ca_case']and r['old_suite']==1 and r['mode']=='at'and r['wire']=='extended')
        framed=lambda values:b''.join(len(bytes.fromhex(v)).to_bytes(2,'big')+bytes.fromhex(v)for v in values)
        binary.update({'ca_responses.bin':framed(previous['responses']+[previous['confirmation_response']]),'ta_responses.bin':framed(row['responses']),'ta_signature.bin':bytes.fromhex(row['signature']),'ta_message.bin':bytes.fromhex(row['message'])})
    for name,value in products.items():
        raw=json.dumps(value,indent=2)+'\n';path=DEST/name
        if args.check:
            if path.read_text()!=raw:raise SystemExit('TA_FIXTURE_DRIFT')
        else:path.write_text(raw)
    for name,raw in binary.items():
        if args.check:
            if (DEST/name).read_bytes()!=raw:raise SystemExit('TA_BINARY_FIXTURE_DRIFT')
        else:(DEST/name).write_bytes(raw)
    print('TA_FIXTURES_CHECKED'if args.check else'TA_FIXTURES_WRITTEN')
if __name__=='__main__':main()
