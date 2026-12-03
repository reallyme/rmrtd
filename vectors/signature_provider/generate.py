# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Independent public OpenSSL ECDSA answers; no production crypto imports."""
import argparse,hashlib,importlib.util,json,subprocess,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];DEST=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('aa_fixture_helpers',ROOT/'vectors/active_authentication/generate.py');aa=importlib.util.module_from_spec(spec);spec.loader.exec_module(aa)
MESSAGE=b'Public synthetic passport signature provider matrix v1\x00\xff'
GROUPS=[12,13,14,15,16,17,18]
HASHES=['sha256','sha384','sha512']
def run(*args,data=None):return subprocess.run(['openssl',*args],input=data,check=True,capture_output=True,timeout=20).stdout
def keys(folder):
    out=[]
    for group,(curve,bits,identifier)in zip(GROUPS,aa.CURVES[4:],strict=True):
        path=folder/'synthetic.der';path.write_bytes(aa.seq(aa.integer(1),aa.tlv(4,(1).to_bytes((bits+7)//8,'big')),aa.tlv(160,aa.oid(identifier))))
        named=run('ec','-inform','DER','-in',str(path),'-pubout','-outform','DER')
        explicit=run('ec','-inform','DER','-in',str(path),'-pubout','-outform','DER','-param_enc','explicit')
        spki=aa.fields(aa.fields(explicit)[0][1]);algorithm=aa.fields(spki[0][1]);parameters=aa.fields(algorithm[1][1]);assert parameters[-1]==(2,b'\1')
        no_h=aa.seq(aa.seq(aa.tlv(*algorithm[0]),aa.seq(*(aa.tlv(*f)for f in parameters[:-1]))),aa.tlv(*spki[1]))
        out.append(dict(group=group,curve=curve,bits=bits,named_hex=named.hex(),explicit_hex=explicit.hex(),no_cofactor_hex=no_h.hex()))
    return out
def verify(data,folder):
    assert data['schema_version']==1 and data['data_class']=='public_synthetic_signature_provider'
    assert data['message_hex']==MESSAGE.hex() and data['keys']==keys(folder)
    assert len(data['cases'])==21
    public=folder/'public.der';signature=folder/'signature.der'
    for row in data['cases']:
        key=next(k for k in data['keys']if k['group']==row['group']);public.write_bytes(bytes.fromhex(key['named_hex']))
        for name in ['signature_der','complement_der']:
            signature.write_bytes(bytes.fromhex(row[name]));run('dgst','-'+row['digest'],'-verify',str(public),'-keyform','DER','-signature',str(signature),data=MESSAGE)
def generate(folder):
    public=keys(folder);cases=[]
    for key in public:
        curve,bits,oid=next(c for c in aa.CURVES if c[0]==key['curve']);private=folder/'synthetic.der';private.write_bytes(aa.seq(aa.integer(1),aa.tlv(4,(1).to_bytes((bits+7)//8,'big')),aa.tlv(160,aa.oid(oid))))
        spki=aa.fields(aa.fields(bytes.fromhex(key['explicit_hex']))[0][1]);algorithm=aa.fields(spki[0][1]);parameters=aa.fields(algorithm[1][1]);order=int.from_bytes(parameters[4][1],'big')
        for digest in HASHES:
            der=run('dgst','-'+digest,'-sign',str(private),'-keyform','DER',data=MESSAGE)
            r,s=[int.from_bytes(value,'big')for _,value in aa.fields(aa.fields(der)[0][1])]
            complement=aa.seq(aa.integer(r),aa.integer(order-s))
            cases.append(dict(id=curve+'_'+digest,group=key['group'],digest=digest,signature_der=der.hex(),complement_der=complement.hex()))
    data=dict(schema_version=1,data_class='public_synthetic_signature_provider',message_hex=MESSAGE.hex(),keys=public,cases=cases);verify(data,folder);return data
def main():
    p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');args=p.parse_args();path=DEST/'cases.json'
    with tempfile.TemporaryDirectory(prefix='public-signature-provider-')as folder:
        if args.check:verify(json.loads(path.read_text()),Path(folder))
        else:path.write_text(json.dumps(generate(Path(folder)),indent=2)+'\n')
    data=json.loads(path.read_text())
    artifacts={'positive_spki.der':bytes.fromhex(data['keys'][0]['named_hex']),'positive_signature.der':bytes.fromhex(data['cases'][0]['signature_der']),'message.bin':bytes.fromhex(data['message_hex'])}
    for name,value in artifacts.items():
        if args.check:
            if (DEST/name).read_bytes()!=value:raise SystemExit('SIGNATURE_ARTIFACT_MISMATCH')
        else:(DEST/name).write_bytes(value)
    artifacts={'cases.json':path.read_bytes(),**artifacts}
    manifest=''.join(hashlib.sha256(value).hexdigest()+'  '+name+'\n'for name,value in artifacts.items())
    if args.check:
        if (DEST/'SHA256SUMS').read_text()!=manifest:raise SystemExit('SIGNATURE_FIXTURE_HASH_MISMATCH')
    else:(DEST/'SHA256SUMS').write_text(manifest)
    print('SIGNATURE_PROVIDER_VERIFIED')
if __name__=='__main__':main()
