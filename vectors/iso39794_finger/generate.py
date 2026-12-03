# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Independent synthetic DER from the retained ISO fingerprint ASN.1 declarations."""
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
TEXT=(ROOT/'iso_finger_amended.asn').read_text()
MAP={'data':'FingerImageDataBlock','representation':'RepresentationBlock','capture':'CaptureDeviceBlock','sampling':'SpatialSamplingRateBlock','segmentation':'SegmentationBlock','segment':'SegmentBlock','annotation':'AnnotationBlock','coordinate':'CoordinateCartesian2DUnsignedShortBlock'}
DOMAINS={'position':'Position','impression':'Impression','format':'ImageDataFormat','technology':'CaptureDeviceTechnologyId','reason':'AnnotationReason'}
DEFAULT={'position':2,'impression':0,'format':2,'technology':3,'reason':2}
ENUMS={m[1]:{int(n):name for name,n in re.findall(r'(\w+)\((\d+)\)',m[2])}for m in re.finditer(r'(\w+)\s*::=\s*ENUMERATED\s*\{([^}]+)\}',TEXT)}
SCHEMAS={}
for match in re.finditer(r'(?m)^\s*(\w+)\s*::=\s*(?:\[APPLICATION \d+\]\s*)?SEQUENCE\s*\{([^}]+)\}',TEXT):
    rows=[]
    for line in match[2].splitlines():
        f=re.match(r'\s*(\w+)\s*\[(\d+)\]\s*(.+?)(,)?\s*$',line)
        if f:rows.append((f[1],int(f[2]),f[3].rstrip(',')))
    SCHEMAS[match[1]]=(rows,'...'in match[2])
SCHEMAS['CoordinateCartesian2DUnsignedShortBlock']=([('x',0,'INTEGER (0..65535)'),('y',1,'INTEGER (0..65535)')],False)
LISTS={'representation_list':'representation','segmentation_list':'segmentation','segment_list':'segment','annotation_list':'annotation','coordinate_list':'coordinate'}
J2K=(ROOT.parent/'positive/displayed_gray.j2k').read_bytes()

def enum(domain,n=None,extension=False,extras=()):
    n=DEFAULT[domain]if n is None else n
    if extension:return ctx(1,(b''if domain=='format'else integer(0,n))+b''.join(extras),True)
    return integer(0,n)

def value(name,type,full):
    type=type.replace(' OPTIONAL','')
    if type in DOMAINS.values():return enum(next(k for k,v in DOMAINS.items()if v==type))
    if type=='VersionBlock':return common.version(year=2023)
    if type=='CaptureDateTimeBlock':return common.date()
    if type=='RegistryIdBlock':return common.registry()
    if type=='CertificationIdBlocks':return sequence(common.registry())
    if type=='QualityBlocks':return sequence(common.scored())
    if type=='PADDataBlock':return common.pad('iso')
    if type=='VendorSpecificDataBlocks':return sequence(common.extended())
    if type=='CommentBlocks':return sequence(common.tlv('1a',b'public synthetic note'))
    if type=='ScoreOrError':return integer(0,0)
    if type=='FingerRotation':return common.tlv('02',common.number(0))
    if type=='UnitDimensionCode':return common.tlv('0a',common.number(0))
    if type=='OCTET STRING':return common.tlv('04',J2K)
    if type=='BOOLEAN':return common.tlv('01',b'\0')
    if type.startswith('INTEGER'):return common.tlv('02',common.number(500 if name=='samplesPerUnit'else 1))
    if type in ['RepresentationBlocks','SegmentationBlocks','SegmentBlocks','AnnotationBlocks']:
        return sequence(sample({'RepresentationBlocks':'representation','SegmentationBlocks':'segmentation','SegmentBlocks':'segment','AnnotationBlocks':'annotation'}[type],full))
    if type=='CoordinatesBlock':return sequence(sample('coordinate'),sample('coordinate'))
    if type in SCHEMAS:return sample(next(k for k,v in MAP.items()if v==type),full)
    raise ValueError('UNKNOWN_SCHEMA_TYPE:'+type)

def fields(kind,full=False):
    out=[]
    for name,n,type in SCHEMAS[MAP[kind]][0]:
        if not full and 'OPTIONAL'in type:continue
        raw=value(name,type,full);base=type.replace(' OPTIONAL','')
        explicit=base in DOMAINS.values()or base=='ScoreOrError'
        out.append(ctx(n,raw if explicit else body(raw),explicit or raw[:1]==b'0'))
    return out

def sample(kind,full=False):
    if kind in MAP:return common.tlv('64'if kind=='data'else'30',b''.join(fields(kind,full)))
    if kind in LISTS:
        count=2 if kind=='coordinate_list'else 1
        return sequence(*[sample(LISTS[kind],full)]*count)
    if kind.startswith('enum_'):return enum(kind[5:])
    raise ValueError('UNKNOWN_KIND')

def replace(kind,n,raw,full=False):
    fs=fields(kind,full);fs=[f for f in fs if f[0]&31!=n];fs.append(raw);fs.sort(key=lambda f:f[0]&31)
    return common.tlv('64'if kind=='data'else'30',b''.join(fs))

def representation(position=2,fmt=2,picture=J2K):
    return sequence(ctx(0,enum('position',position),True),ctx(1,enum('impression'),True),ctx(2,enum('format',fmt),True),ctx(3,picture))

def build():
    rows=[]
    def add(id,kind,raw,reason='accept'):
        rows.append(dict(id=id,kind=kind,input_hex=raw.hex(),reason=reason))
    for kind in MAP:
        for full in [False,True]:add(f'{kind}_{int(full)}',kind,sample(kind,full))
        fs=fields(kind);allfields=fields(kind,True);tag='64'if kind=='data'else'30';encoded=sample(kind,True)
        for name,n,t in SCHEMAS[MAP[kind]][0]:
            if 'OPTIONAL'not in t:add(f'{kind}_missing_{n}',kind,common.tlv(tag,b''.join(f for f in fs if f[0]&31!=n)),'common_missing_field')
        add(kind+'_duplicate',kind,common.tlv(tag,b''.join(allfields+[allfields[-1]])),'common_duplicate_field')
        if len(allfields)>1:add(kind+'_reordered',kind,common.tlv(tag,b''.join(reversed(allfields))),'common_field_order')
        add(kind+'_unknown',kind,common.tlv(tag,b''.join(fs+[ctx(30,b'future')])),'accept'if SCHEMAS[MAP[kind]][1]else'common_unknown_field')
        add(kind+'_wrong_form',kind,common.tlv(tag,bytes([allfields[0][0]^32])+allfields[0][1:]+b''.join(allfields[1:])),'common_der'if allfields[0][0]&32==0 else'common_tag')
        for n in range(len(encoded)):add(f'{kind}_prefix_{n}',kind,encoded[:n],'common_der')
        add(kind+'_suffix',kind,encoded+b'\0','common_der')
    for domain,type in DOMAINS.items():
        codes=ENUMS[type+'Code']
        for n in range(1025 if domain=='position'else 256):
            for ext in ([False]if domain=='format'else[False,True]):add(f'enum_{domain}_{int(ext)}_{n}','enum_'+domain,enum(domain,n,ext),'accept'if n in codes else'enum_code')
        add('enum_'+domain+'_future','enum_'+domain,ctx(2,b'x'),'common_choice')
        for suffix,raw,reason in [('negative',integer(0,-1),'common_integer'),('empty',ctx(0,b''),'common_integer'),('nonminimal',ctx(0,b'\0\0'),'common_integer'),('wide',integer(0,2**32),'common_range')]:
            add('enum_'+domain+'_'+suffix,'enum_'+domain,raw,reason)
        add('enum_'+domain+'_extension','enum_'+domain,enum(domain,extension=True,extras=[integer(2,7)]))
        if domain!='format':add('enum_'+domain+'_missing_fallback','enum_'+domain,ctx(1,integer(2,7),True),'common_missing_field')
    for domain,typ in [('position','AnsiNistItlPalmPositionCode'),('impression','AnsiNistItlImpressionCode')]:
        for n in range(256):add(f'amended_{domain}_{n}','enum_'+domain,enum(domain,extension=True,extras=[integer(1,n)]),'accept'if n in ENUMS[typ]else'enum_code')
        add('amended_'+domain+'_duplicate','enum_'+domain,enum(domain,extension=True,extras=[integer(1,next(iter(ENUMS[typ])))]*2),'common_duplicate_field')
        add('amended_'+domain+'_negative','enum_'+domain,enum(domain,extension=True,extras=[integer(1,-1)]),'common_integer')
    add('format_empty_extension','enum_format',enum('format',extension=True))
    add('representation_opaque_format','representation',replace('representation',2,ctx(2,enum('format',extension=True,extras=[ctx(0,b'future format')]),True)))
    for n in [8,10,11]:
        for b in range(256):add(f'boolean_{n}_{b}','representation',replace('representation',n,ctx(n,bytes([b]))),'accept'if b in [0,255]else'boolean')
        for b in [b'',b'\0\0']:add(f'boolean_{n}_length_{len(b)}','representation',replace('representation',n,ctx(n,b)),'boolean')
    for n in range(256):
        add(f'units_{n}','sampling',sequence(integer(0,0),integer(1,n)),'accept'if n<=1 else'enum_code')
        add(f'confidence_{n}','segment',replace('segment',4,ctx(4,integer(0,n),True)),'accept'if n<=100 else'common_range')
        add(f'comment_byte_{n}','representation',replace('representation',15,ctx(15,common.tlv('1a',bytes([n])),True)),'accept'if 32<=n<=126 else'comment')
    for n in range(361):add(f'rotation_{n}','representation',replace('representation',9,integer(9,n)),'accept'if n<=359 else'range')
    for n in range(257):add(f'orientation_{n}','segment',replace('segment',2,integer(2,n)),'accept'if n<=255 else'range')
    for kind,n in [('sampling',0),('coordinate',0),('coordinate',1)]:
        for v in [-1,0,1,255,256,65535,65536]:add(f'{kind}_range_{n}_{str(v).replace("-","minus")}',kind,replace(kind,n,integer(n,v)),'common_integer'if v<0 else'accept'if v<=65535 else'range')
    for ext in [False,True]:add(f'confidence_error_{int(ext)}','segment',replace('segment',4,ctx(4,ctx(1,common.choice(0,ext),True),True)))
    add('confidence_unknown_error','segment',replace('segment',4,ctx(4,ctx(1,common.choice(1),True),True)),'common_enum_code')
    add('confidence_undeclared','segment',replace('segment',4,ctx(4,ctx(2,b'x'),True)),'common_choice')
    for kind,element in LISTS.items():
        for count in [0,1,2,16,17,128,129]:
            reason='common_list_limit'if count>(16 if element=='representation'else 128)else'coordinate_count'if element=='coordinate'and count<2 else'representation_count'if element=='representation'and count==0 else'accept'
            add(f'{kind}_{count}',kind,sequence(*[sample(element)]*count),reason)
        add(kind+'_unwrapped',kind,sample(element),'common_tag')
    for code,magic in [(0,b'P2'),(0,b'P5'),(1,b'\xff\xa0'),(2,b'\xff\x4f\xff\x51'),(3,b'\xff\x4f\xff\x51'),(4,b'\x89PNG\r\n\x1a\n')]:
        add('format_image_'+magic.hex()+'_'+str(code),'representation',representation(fmt=code,picture=magic+b'\n2 2\n255\n'+bytes(4)))
    add('format_image_jp2','representation',representation(picture=(ROOT.parent/'positive/displayed_gray.jp2').read_bytes()))
    add('format_image_rgb','representation',representation(picture=(ROOT.parent/'positive/displayed_rgb.jp2').read_bytes()))
    add('format_image_wrong','representation',representation(picture=b'\xff\xd8\xff'+bytes(12)),'image_encoding')
    add('image_empty','representation',representation(picture=b''),'image_encoding')
    for n in [131072,131073]:add(f'image_limit_{n}','representation',representation(picture=b'\xff\x4f\xff\x51'+bytes(n-4)),'accept'if n==131072 else'image_limit')
    for n in [4096,4097]:add(f'comment_limit_{n}','representation',replace('representation',15,ctx(15,common.tlv('1a',b'x'*n),True)),'accept'if n==4096 else'common_octet_limit')
    for n in [4,5]:add(f'comment_aggregate_{n}','representation',replace('representation',15,ctx(15,common.tlv('1a',b'x'*4096)*n,True)),'accept'if n==4 else'common_octet_limit')
    add('comment_wrong_tag','representation',replace('representation',15,ctx(15,common.tlv('16',b'note'),True)),'comment')
    add('comment_empty_list','representation',replace('representation',15,ctx(15,b'',True)))
    add('comment_empty_value','representation',replace('representation',15,ctx(15,common.tlv('1a',b''),True)))
    for n in [0,1,2,16,17]:add(f'data_representations_{n}','data',replace('data',1,ctx(1,sample('representation')*n,True)),'representation_count'if n==0 else'common_list_limit'if n>16 else'accept')
    add('multi_finger','data',replace('data',1,ctx(1,representation(2)+representation(7),True)))
    for positions in [(2,3),(1,6),(0,2)]:
        add(f'common_subtype_{positions[0]}_{positions[1]}','data',replace('data',1,ctx(1,b''.join(representation(n)for n in positions),True)))
    add('data_left','data',replace('data',1,ctx(1,representation(7),True)))
    add('data_compound','data',replace('data',1,ctx(1,representation(13),True)))
    opaque=replace('representation',2,ctx(2,enum('format',extension=True),True))
    add('data_opaque_format','data',replace('data',1,ctx(1,opaque,True)))
    outside=replace('segment',1,ctx(1,sequence(integer(0,2),integer(1,1))+sample('coordinate'),True))
    segmentation=replace('segmentation',1,ctx(1,outside,True))
    add('inspection_coordinates_outside','representation',replace('representation',12,ctx(12,segmentation,True)))
    add('capture_missing_model','capture',sequence(ctx(1,enum('technology'),True)),'common_missing_field')
    coordinate=sample('coordinate');large=replace('segment',1,ctx(1,coordinate*128,True))
    add('aggregate_work_limit','segment_list',sequence(*[large]*8),'node_limit')
    future=integer(0,1)
    for _ in range(35):future=ctx(30,future,True)
    add('deep_extension','annotation',sequence(*fields('annotation'),future),'common_der')
    return dict(schema_version=1,data_class='public_synthetic_iso39794_finger',cases=rows)

def artifacts():
    return {'cases.json':(json.dumps(build(),indent=2)+'\n').encode(),'full.der':sample('data',True),'minimal.der':sample('data'),'multi.der':replace('data',1,ctx(1,representation(2)+representation(7),True)),'left.der':replace('data',1,ctx(1,representation(7),True))}

def main():
    p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');args=p.parse_args();files=artifacts()
    files['SHA256SUMS']=''.join(f'{hashlib.sha256(v).hexdigest()}  {k}\n'for k,v in files.items()).encode()
    if args.check:
        if any((ROOT/k).read_bytes()!=v for k,v in files.items()):raise SystemExit('FINGER_VECTORS_DIFFER')
        print('FINGER_VECTORS_MATCH')
    else:
        for k,v in files.items():(ROOT/k).write_bytes(v)
        print('FINGER_VECTORS_WRITTEN',len(build()['cases']))
if __name__=='__main__':main()
