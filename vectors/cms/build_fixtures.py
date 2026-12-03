# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Explicitly refresh synthetic public CMS fixtures; never write private keys.

Requires Python cryptography. Not needed to execute permanent Rust tests.
Fresh keys make refreshes deliberate: review and update the SHA-256 manifest.
"""
from datetime import datetime, timezone, timedelta
import hashlib
import json
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding
from cryptography.x509.oid import NameOID
DEST=Path(__file__).resolve().parent

def tlv(tag, value):
    n=len(value)
    length=bytes([n]) if n<128 else n.to_bytes((n.bit_length()+7)//8,"big")
    if n>=128: length=bytes([128|len(length)])+length
    return bytes([tag])+length+value

def seq(*values): return tlv(48,b"".join(values))
def integer(n):
    raw=n.to_bytes(max(1,(n.bit_length()+7)//8),"big")
    return tlv(2,(b"\0" if raw[0]&128 else b"")+raw)
def oid(text):
    arcs=list(map(int,text.split('.')));out=bytearray()
    for n in [40*arcs[0]+arcs[1],*arcs[2:]]:
        raw=[n&127];n>>=7
        while n:raw.insert(0,128|(n&127));n>>=7
        out.extend(raw)
    return tlv(6,bytes(out))
def alg(text,params=b""):return seq(oid(text),params)
DIGESTS={'sha1':('1.3.14.3.2.26',hashes.SHA1),'sha224':('2.16.840.1.101.3.4.2.4',hashes.SHA224),'sha256':('2.16.840.1.101.3.4.2.1',hashes.SHA256),'sha384':('2.16.840.1.101.3.4.2.2',hashes.SHA384),'sha512':('2.16.840.1.101.3.4.2.3',hashes.SHA512)}
RSA_OIDS=dict(zip(DIGESTS,['1.2.840.113549.1.1.5','1.2.840.113549.1.1.14','1.2.840.113549.1.1.11','1.2.840.113549.1.1.12','1.2.840.113549.1.1.13'],strict=True))
EC_OIDS=dict(zip(DIGESTS,['1.2.840.10045.4.1',*[f'1.2.840.10045.4.3.{i}' for i in range(1,5)]],strict=True))
SOD='2.23.136.1.1.1';CARD='0.4.0.127.0.7.3.2.1'
def attr(name,*values):return seq(oid(name),tlv(49,b''.join(sorted(values))))
def cert(key,serial,subject,issuer,issuer_key,issuer_public,ca=False):
    name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,subject)])
    issuer_name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,issuer)])
    return (x509.CertificateBuilder().subject_name(name).issuer_name(issuer_name).public_key(key.public_key()).serial_number(serial)
        .not_valid_before(datetime(2024,1,1,tzinfo=timezone.utc)).not_valid_after(datetime(2034,1,1,tzinfo=timezone.utc))
        .add_extension(x509.BasicConstraints(ca=ca,path_length=1 if ca else None),critical=True)
        .add_extension(x509.KeyUsage(digital_signature=not ca,content_commitment=False,key_encipherment=False,data_encipherment=False,key_agreement=False,key_cert_sign=ca,crl_sign=ca,encipher_only=None,decipher_only=None),critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_public),critical=False).sign(issuer_key,hashes.SHA256()))
def lds(digest='sha256',version=0):
    identifier,_=DIGESTS[digest]
    entries=[seq(integer(i),tlv(4,hashlib.new(digest,f'synthetic DG{i}'.encode()).digest())) for i in [1,2]]
    tail=[seq(tlv(19,b'0107'),tlv(19,b'040000'))] if version else []
    return seq(integer(version),alg(identifier),seq(*entries),*tail)
def cms(key,certificate,root,kind,digest,style='rsa',ski=False,legacy=None,salt=None,mgf=None):
    content=lds(digest,1) if kind=='sod' else tlv(49,seq(oid('0.4.0.127.0.7.2.2.4.2.2'),integer(2),integer(12)))
    content_type=legacy or (SOD if kind=='sod' else CARD)
    identifier,hash_class=DIGESTS[digest];hash_alg=hash_class()
    attributes=sorted([attr('1.2.840.113549.1.9.3',oid(content_type)),attr('1.2.840.113549.1.9.4',tlv(4,hashlib.new(digest,content).digest()))])
    signed=tlv(49,b''.join(attributes))
    if style=='ec':signature=key.sign(signed,ec.ECDSA(hash_alg));signature_algorithm=alg(EC_OIDS[digest])
    elif style=='pss':
        salt=hash_alg.digest_size if salt is None else salt;mgf=mgf or digest;mgf_oid,mgf_class=DIGESTS[mgf]
        parameters=[]
        if digest!='sha1':parameters.append(tlv(160,alg(identifier,tlv(5,b''))))
        if mgf!='sha1':parameters.append(tlv(161,alg('1.2.840.113549.1.1.8',alg(mgf_oid,tlv(5,b'')))))
        if salt!=20:parameters.append(tlv(162,integer(salt)))
        signature_algorithm=alg('1.2.840.113549.1.1.10',seq(*parameters))
        signature=key.sign(signed,padding.PSS(mgf=padding.MGF1(mgf_class()),salt_length=salt),hash_alg)
    else:signature=key.sign(signed,padding.PKCS1v15(),hash_alg);signature_algorithm=alg(RSA_OIDS[digest],tlv(5,b''))
    sid=tlv(128,certificate.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest) if ski else seq(certificate.issuer.public_bytes(),integer(certificate.serial_number))
    signer=seq(integer(3 if ski else 1),sid,alg(identifier),tlv(160,b''.join(attributes)),signature_algorithm,tlv(4,signature))
    certificates=sorted([certificate.public_bytes(serialization.Encoding.DER),root.public_bytes(serialization.Encoding.DER)])
    return seq(oid('1.2.840.113549.1.7.2'),tlv(160,seq(integer(3),tlv(49,alg(identifier)),seq(oid(content_type),tlv(160,tlv(4,content))),tlv(160,b''.join(certificates)),tlv(49,signer))))
def direct_crl(key,root,revoked=False,offset=-600,next_offset=3600,delta=False,number=1):
    now=datetime.fromtimestamp(1783036800,timezone.utc)
    def utc(offset):return tlv(23,(now+timedelta(seconds=offset)).strftime('%y%m%d%H%M%SZ').encode('ascii'))
    algorithm=alg('1.2.840.113549.1.1.11',tlv(5,b''))
    fields=[integer(1),algorithm,root.subject.public_bytes(),utc(offset)]
    if next_offset is not None:fields.append(utc(next_offset))
    if revoked:fields.append(seq(seq(integer(101),utc(-2000))))
    ski=root.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
    extensions=[seq(oid('2.5.29.20'),tlv(4,integer(number))),seq(oid('2.5.29.35'),tlv(4,seq(tlv(128,ski))))]
    if delta:extensions.append(seq(oid('2.5.29.27'),tlv(1,b'\xff'),tlv(4,integer(1))))
    fields.append(tlv(160,seq(*extensions)))
    tbs=seq(*fields);signature=key.sign(tbs,padding.PKCS1v15(),hashes.SHA256())
    return seq(tbs,algorithm,tlv(3,b'\0'+signature))
def main():
    root_key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    root=cert(root_key,100,'Synthetic CSCA','Synthetic CSCA',root_key,root_key.public_key(),True)
    rsa_key=rsa.generate_private_key(public_exponent=65537,key_size=2048);ec_key=ec.generate_private_key(ec.SECP256R1())
    rsa_cert=cert(rsa_key,101,'Synthetic RSA DSC','Synthetic CSCA',root_key,root_key.public_key())
    ec_cert=cert(ec_key,102,'Synthetic EC DSC','Synthetic CSCA',root_key,root_key.public_key())
    unrelated_key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    unrelated=cert(unrelated_key,200,'Synthetic CSCA','Synthetic CSCA',unrelated_key,unrelated_key.public_key(),True)
    files={'csca_unrelated.der':unrelated.public_bytes(serialization.Encoding.DER),'csca.der':root.public_bytes(serialization.Encoding.DER),'rsa_dsc.der':rsa_cert.public_bytes(serialization.Encoding.DER),'ec_dsc.der':ec_cert.public_bytes(serialization.Encoding.DER),'lds_v0.der':lds(),'lds_v1.der':lds(version=1)}
    for digest in DIGESTS:
        for style,key,certificate in [('rsa',rsa_key,rsa_cert),('ec',ec_key,ec_cert),('pss',rsa_key,rsa_cert)]:
            files[f'sod_{style}_{digest}.der']=cms(key,certificate,root,'sod',digest,style)
    files['sod_ski.der']=cms(rsa_key,rsa_cert,root,'sod','sha256',ski=True)
    files['card_security.der']=cms(rsa_key,rsa_cert,root,'card','sha256')
    files['card_security_ec.der']=cms(ec_key,ec_cert,root,'card','sha384','ec',ski=True)
    files['sod_pss_salt0.der']=cms(rsa_key,rsa_cert,root,'sod','sha256','pss',salt=0)
    files['sod_pss_mgf384.der']=cms(rsa_key,rsa_cert,root,'sod','sha256','pss',mgf='sha384')
    files['sod_legacy.der']=cms(rsa_key,rsa_cert,root,'sod','sha256',legacy='1.3.27.1.1.1')
    files['sod_sdu.der']=cms(rsa_key,rsa_cert,root,'sod','sha256',legacy='1.2.528.1.1006.1.20.1')
    files.update({'crl_good.der':direct_crl(root_key,root),'crl_revoked.der':direct_crl(root_key,root,revoked=True),'crl_stale.der':direct_crl(root_key,root,offset=-7200,next_offset=-3600),'crl_future.der':direct_crl(root_key,root,offset=600),'crl_missing_next.der':direct_crl(root_key,root,next_offset=None),'crl_delta.der':direct_crl(root_key,root,delta=True),'crl_newer.der':direct_crl(root_key,root,offset=-100,number=2)})
    for name,raw in files.items():(DEST/name).write_bytes(raw)
    (DEST/'sha256.json').write_text(json.dumps({name:hashlib.sha256(raw).hexdigest() for name,raw in files.items()},indent=2)+'\n')
if __name__=='__main__':main()
