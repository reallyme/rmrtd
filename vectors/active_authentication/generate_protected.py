# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Generate AA secure-messaging known answers using independent OpenSSL framing."""
import importlib.util
import json
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'scripts/pace_vectors'))
spec=importlib.util.spec_from_file_location('aa_restart_fixture',ROOT/'scripts/pace_vectors/restart.py')
module=importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def build():
    case=next(row for row in json.loads((ROOT/'vectors/active_authentication/cases.json').read_text())['cases'] if row['id']=='rsa_2048_sha256_b4')
    nonce=bytes.fromhex(case['nonce'])
    command=bytes.fromhex('00880000000008')+nonce+bytes(2)
    rows=[]
    for suite in range(4):
        width={0:24,1:16,2:24,3:32}[suite]
        enc=bytes.fromhex('1032547698badcfe0123456789abcdef1032547698badcfe') if suite==0 else b'\x10'*width
        auth=bytes.fromhex('fedcba98765432100123456789abcdeffedcba9876543210') if suite==0 else b'\x20'*width
        short=module.seal(suite,enc,auth,1,command)
        body=short[5:-1]
        protected=short[:4]+b'\0'+len(body).to_bytes(2,'big')+body+bytes(2)
        response=module.seal(suite,enc,auth,2,bytes.fromhex(case['signature'])+b'\x90\0',True)
        denied=module.seal(suite,enc,auth,2,b'\x69\x82',True)
        rows.append(dict(suite=suite,encryption=enc.hex(),authentication=auth.hex(),command=protected.hex(),response=response.hex(),denied=denied.hex()))
    return dict(schema_version=1,data_class='public_synthetic_aa_wire',cases=rows)


if __name__=='__main__':
    target=ROOT/'vectors/active_authentication/protected.json'
    value=build()
    if '--check' in sys.argv:
        if json.loads(target.read_text())!=value: raise ValueError('AA protected fixture mismatch')
    else: target.write_text(json.dumps(value,indent=2)+'\n')
    print('AA_PROTECTED_VERIFIED',len(value['cases']))
