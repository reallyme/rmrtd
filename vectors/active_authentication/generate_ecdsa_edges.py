# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Retain the second ECDSA s representative, checked independently with OpenSSL."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from cryptography.hazmat.primitives.asymmetric import utils
DEST=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('aa_fixture_schema',DEST/'generate.py')
schema=importlib.util.module_from_spec(spec)
spec.loader.exec_module(schema)


def build():
    corpus=json.loads((DEST/'cases.json').read_text())['cases'];out=[]
    with tempfile.TemporaryDirectory(prefix='aa-public-ecdsa-')as folder:
        public=Path(folder)/'public.pem';signature_file=Path(folder)/'signature.der'
        for row in corpus:
            if row['kind']!='ec' or not row['valid'] or not row['id'].endswith('_named'):continue
            explicit=next(other for other in corpus if other['id']==row['id'].replace('_named','_explicit'))
            spki=schema.fields(schema.fields(bytes.fromhex(explicit['dg15']))[0][1])[0][1]
            algorithm=schema.fields(spki)[0][1];parameters=schema.fields(algorithm)[1][1]
            q=int.from_bytes(schema.fields(parameters)[4][1],'big')
            raw=bytes.fromhex(row['signature']);width=len(raw)//2
            r,s=int.from_bytes(raw[:width],'big'),int.from_bytes(raw[width:],'big')
            alternative=utils.encode_dss_signature(r,q-s)
            named=schema.fields(bytes.fromhex(row['dg15']))[0][1]
            public.write_bytes(schema.run('pkey','-pubin','-inform','DER','-outform','PEM',data=named))
            signature_file.write_bytes(alternative)
            subprocess.run(['openssl','dgst','-'+row['digest'],'-verify',str(public),'-signature',str(signature_file)],input=bytes.fromhex(row['nonce']),capture_output=True,check=True)
            out.append(dict(row,id=row['id']+'_s_complement',signature=(raw[:width]+(q-s).to_bytes(width,'big')).hex(),representative=alternative.hex()))
    return out


if __name__=='__main__':
    value=build();target=DEST/'ecdsa_edges.json'
    if '--check'in sys.argv:
        if json.loads(target.read_text())!=value:raise ValueError('ECDSA edge fixture mismatch')
    else:target.write_text(json.dumps(value,indent=2)+'\n')
    print('AA_ECDSA_EDGES_VERIFIED',len(value))
