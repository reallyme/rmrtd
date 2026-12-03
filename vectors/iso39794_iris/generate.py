# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Independent synthetic DER built from the retained ISO iris declarations."""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
ROOT=Path(__file__).resolve().parent
_spec=importlib.util.spec_from_file_location('common_wire',ROOT.parent/'iso39794_common/generate.py')
common=importlib.util.module_from_spec(_spec);_spec.loader.exec_module(common)
ctx,integer,sequence,body=common.ctx,common.integer,common.sequence,common.body
TEXT=(ROOT/'iso_iris.asn').read_text()
MAP={'data':'IrisImageDataBlock','representation':'RepresentationBlock','capture':'CaptureDeviceBlock','localisation':'LocalisationBlock','roll':'RollAngleBlock'}
DOMAINS={'eye':'EyeLabel','kind':'IrisImageKind','format':'ImageDataFormat','horizontal':'HorizontalOrientation','vertical':'VerticalOrientation','history':'CompressionHistory','technology':'CaptureDeviceTechnologyId','error':'RangingError'}
CHOICES={'kind','format','technology'}
DEFAULT={'eye':1,'kind':1,'format':3,'horizontal':1,'vertical':1,'history':1,'technology':1,'error':0}
ENUMS={m[1]:{int(n):name for name,n in re.findall(r'(\w+)\s*\((\d+)\)',m[2])}for m in re.finditer(r'(\w+)\s*::=\s*ENUMERATED\s*\{([^}]+)\}',TEXT)}
SCHEMAS={}
for match in re.finditer(r'(?m)^\s*(\w+)\s*::=\s*(?:\[APPLICATION \d+\]\s*)?SEQUENCE\s*\{([^}]+)\}',TEXT):
    rows=[]
    for line in match[2].splitlines():
        f=re.match(r'\s*(\w+)\s*\[(\d+)\]\s*(.+?)(,)?\s*$',line)
        if f:rows.append((f[1],int(f[2]),' '.join(f[3].rstrip(',').split())))
    SCHEMAS[match[1]]=(rows,'...'in match[2])
J2K=(ROOT.parent/'positive/displayed_gray.j2k').read_bytes()
def enum(domain,n=None,extension=False,extras=()):
    n=DEFAULT[domain]if n is None else n
    if domain not in CHOICES:return common.tlv('0a',common.number(n))
    if extension:return ctx(1,(b''if domain=='format'else integer(0,n))+b''.join(extras),True)
    return integer(0,n)
def value(name,typ,full):
    typ=typ.replace(' OPTIONAL','')
    if typ.endswith('Code'):return enum(next(k for k,v in DOMAINS.items()if v+'Code'==typ))
    if typ in [DOMAINS[k]for k in CHOICES]:return enum(next(k for k,v in DOMAINS.items()if v==typ))
    if typ=='VersionBlock':return common.version(year=2021)
    if typ=='CaptureDateTimeBlock':return common.date()
    if typ=='RegistryIdBlock':return common.registry()
    if typ=='CertificationIdBlocks':return sequence(common.registry())
    if typ=='QualityBlocks':return sequence(common.scored())
    if typ=='PADDataBlock':return common.pad('iso')
    if typ=='OCTET STRING':return common.tlv('04',J2K)
    if typ=='RangeOrError':return integer(0,300)
    if typ.startswith('INTEGER'):return common.tlv('02',common.number(8 if name=='bitDepth'else 0))
    if typ in ['Coordinate','Diameter']:return common.tlv('02',common.number(1))
    if typ=='RepresentationBlocks':return sequence(sample('representation',full))
    if typ in SCHEMAS:return sample(next(k for k,v in MAP.items()if v==typ),full)
    raise ValueError('UNKNOWN_SCHEMA_TYPE:'+typ)
def fields(kind,full=False):
    out=[]
    for name,n,typ in SCHEMAS[MAP[kind]][0]:
        if not full and 'OPTIONAL'in typ:continue
        raw=value(name,typ,full);base=typ.replace(' OPTIONAL','')
        explicit=base in [DOMAINS[k]for k in CHOICES]or base=='RangeOrError'
        out.append(ctx(n,raw if explicit else body(raw),explicit or raw[:1]==b'0'))
    return out
def sample(kind,full=False):
    if kind in MAP:return common.tlv('66'if kind=='data'else'30',b''.join(fields(kind,full)))
    if kind=='representation_list':return sequence(sample('representation',full))
    if kind=='range':return integer(0,300)
    if kind.startswith('enum_'):return enum(kind[5:])
    raise ValueError('UNKNOWN_KIND')
def replace(kind,n,raw,full=False):
    fs=[f for f in fields(kind,full)if f[0]&31!=n]+[raw];fs.sort(key=lambda f:f[0]&31)
    return common.tlv('66'if kind=='data'else'30',b''.join(fs))
def representation(eye=1,fmt=3,picture=J2K,depth=8,full=False):
    fs=fields('representation',full)
    replacements={0:integer(0,eye),2:integer(2,depth),3:ctx(3,enum('format',fmt),True),8:ctx(8,picture)}
    return sequence(*[replacements.get(f[0]&31,f)for f in fs])
def data(reps):return replace('data',1,ctx(1,b''.join(reps),True))
def build():
    rows=[]
    def add(id,kind,raw,reason='accept'):rows.append(dict(id=id,kind=kind,input_hex=raw.hex(),reason=reason))
    for kind in MAP:
        for full in [False,True]:add(f'{kind}_{int(full)}',kind,sample(kind,full))
        fs=fields(kind);allfields=fields(kind,True);tag='66'if kind=='data'else'30';encoded=sample(kind,True)
        for name,n,t in SCHEMAS[MAP[kind]][0]:
            if 'OPTIONAL'not in t:add(f'{kind}_missing_{n}',kind,common.tlv(tag,b''.join(f for f in fs if f[0]&31!=n)),'common_missing_field')
        add(kind+'_duplicate',kind,common.tlv(tag,b''.join(allfields+[allfields[-1]])),'common_duplicate_field')
        if len(allfields)>1:add(kind+'_reordered',kind,common.tlv(tag,b''.join(reversed(allfields))),'common_field_order')
        add(kind+'_unknown',kind,common.tlv(tag,b''.join(fs+[ctx(30,b'future')])),'accept'if SCHEMAS[MAP[kind]][1]else'common_unknown_field')
        add(kind+'_wrong_form',kind,common.tlv(tag,bytes([allfields[0][0]^32])+allfields[0][1:]+b''.join(allfields[1:])),'common_der'if allfields[0][0]&32==0 else'common_tag')
        for n in range(len(encoded)):add(f'{kind}_prefix_{n}',kind,encoded[:n],'common_der')
        add(kind+'_suffix',kind,encoded+b'\0','common_der')
    for domain,typ in DOMAINS.items():
        codes=ENUMS[typ+'Code']
        for n in range(256):
            for ext in ([False,True]if domain in ['kind','technology']else[False]):add(f'enum_{domain}_{int(ext)}_{n}','enum_'+domain,enum(domain,n,ext),'accept'if n in codes else'enum_code')
        choice=domain in CHOICES
        if choice:
            add('enum_'+domain+'_future','enum_'+domain,ctx(2,b'x'),'common_choice')
            add('enum_'+domain+'_extension','enum_'+domain,enum(domain,extension=True,extras=[integer(2,7)]))
            if domain!='format':add('enum_'+domain+'_missing_fallback','enum_'+domain,ctx(1,integer(2,7),True),'common_missing_field')
        for suffix,n,reason in [('negative',-1,'common_integer'),('wide',2**32,'common_range')]:add('enum_'+domain+'_'+suffix,'enum_'+domain,enum(domain,n),reason)
        for suffix,b in [('empty',b''),('nonminimal',b'\0\0')]:add('enum_'+domain+'_'+suffix,'enum_'+domain,ctx(0,b)if choice else common.tlv('0a',b),'common_integer'if choice else'common_der')
    add('format_empty_extension','enum_format',enum('format',extension=True))
    add('representation_opaque_format','representation',replace('representation',3,ctx(3,enum('format',extension=True,extras=[ctx(0,b'future')]),True)))
    for mask in range(64):add(f'localisation_presence_{mask}','localisation',sequence(*[integer(n,1)for n in range(6)if mask&(1<<n)]))
    for n in range(6):
        for v in [-1,0,1,65535,65536]:add(f'localisation_bound_{n}_{v}','localisation',sequence(integer(n,v)),'common_integer'if v<0 else'accept'if 1<=v<=65535 else'range')
    for n in [0,2,4]:add(f'localisation_inverted_{n}','localisation',sequence(integer(n,2),integer(n+1,1)),'localisation_order')
    for n in [0,1]:
        for v in [-1,0,1,65534,65535]:add(f'roll_bound_{n}_{v}','roll',replace('roll',n,integer(n,v)),'common_integer'if v<0 else'accept'if v<=65534 else'range')
    for v in [-1,0,1,2,65533,65534,65535]:add(f'range_distance_{v}','range',integer(0,v),'common_integer'if v<0 else'accept'if 2<=v<=65533 else'range')
    for n in range(256):add(f'range_error_{n}','range',integer(1,n),'accept'if n<=2 else'enum_code')
    for suffix,raw,reason in [('unknown',ctx(2,b'x'),'common_choice'),('constructed',ctx(0,integer(0,3),True),'common_tag'),('nested_error',ctx(1,integer(0,1),True),'common_tag')]:add('range_'+suffix,'range',raw,reason)
    for n in [7,8,16,24,25]:add(f'bit_depth_{n}','representation',replace('representation',2,integer(2,n)),'accept'if 8<=n<=24 else'range')
    for code,magic in [(0,b'P5'),(1,b'P6'),(2,b'\x89PNG\r\n\x1a\n'),(3,b'\xff\x4f\xff\x51'),(4,b'\xff\x4f\xff\x51')]:add(f'image_format_{code}','representation',representation(fmt=code,picture=magic+b'\n2 2\n255\n'+bytes(12)))
    for code,magic in [(0,b'P2'),(1,b'P3'),(3,b'\xff\xd8\xff')]:add(f'image_wrong_{code}','representation',representation(fmt=code,picture=magic),'image_encoding')
    add('image_empty','representation',representation(picture=b''),'image_encoding')
    add('image_jp2','representation',representation(picture=(ROOT.parent/'positive/displayed_gray.jp2').read_bytes()))
    for depth in [8,24]:add(f'image_rgb_{depth}','representation',representation(picture=(ROOT.parent/'positive/displayed_rgb.jp2').read_bytes(),depth=depth))
    add('image_vga_mismatch','representation',replace('representation',1,ctx(1,enum('kind',2),True)))
    for n in [131072,131073]:add(f'image_limit_{n}','representation',representation(picture=b'\xff\x4f\xff\x51'+bytes(n-4)),'accept'if n==131072 else'image_limit')
    for n in [0,1,2,16,17]:add(f'data_representations_{n}','data',data([representation()]*n),'representation_count'if n==0 else'common_list_limit'if n>16 else'accept')
    add('representation_list','representation_list',sample('representation_list'))
    add('representation_list_empty','representation_list',sequence(),'representation_count')
    for eyes in [(1,2),(0,0),(1,1)]:add(f'data_eyes_{eyes[0]}_{eyes[1]}','data',data([representation(e)for e in eyes]))
    add('data_left','data',data([representation(2)]))
    add('data_unknown_eye','data',data([representation(0)]))
    add('data_opaque_format','data',data([replace('representation',3,ctx(3,enum('format',extension=True),True))]))
    add('data_full_work_limit','data',data([representation(full=True)]*16),'node_limit')
    for year in [2020,2021]:add(f'version_{year}','data',replace('data',0,ctx(0,body(common.version(year=year)),True)),'version'if year<2021 else'accept')
    future=integer(0,1)
    for _ in range(35):future=ctx(30,future,True)
    add('deep_extension','capture',sequence(future),'common_der')
    return dict(schema_version=1,data_class='public_synthetic_iso39794_iris',cases=rows)
def artifacts():return {'cases.json':(json.dumps(build(),indent=2)+'\n').encode(),'full.der':sample('data',True),'minimal.der':sample('data'),'left.der':data([representation(2)])}
def main():
    p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');args=p.parse_args();files=artifacts()
    files['SHA256SUMS']=''.join(f'{hashlib.sha256(v).hexdigest()}  {k}\n'for k,v in files.items()).encode()
    if args.check:
        if any((ROOT/k).read_bytes()!=v for k,v in files.items()):raise SystemExit('IRIS_VECTORS_DIFFER')
        print('IRIS_VECTORS_MATCH')
    else:
        for k,v in files.items():(ROOT/k).write_bytes(v)
        print('IRIS_VECTORS_WRITTEN',len(build()['cases']))
if __name__=='__main__':main()
