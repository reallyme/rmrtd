# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Independent first-edition FIR wire fixtures; no implementation output inputs."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import struct
import zlib

DEST = Path(__file__).resolve().parent
ROOT = DEST.parents[1]


def image(payload=b'\xff\xa0synthetic', position=2, count=1, number=1,
          quality=100, impression=0, width=2, height=2):
    return struct.pack('>IBBBBBHHB', 14+len(payload), position, count, number,
                       quality, impression, width, height, 0)+payload


def record(images=None, compression=2, depth=8, level=31, units=1,
           scan=(500,500), resolution=(500,500), device=0):
    images=[image()] if images is None else images
    body=b''.join(images)
    return (b'FIR\0' + b'010\0' + (32+len(body)).to_bytes(6,'big')
            +struct.pack('>HHBBHHHHBBH', device,level,len(images),units,
                         *scan,*resolution,depth,compression,0)+body)


def tlv(tag, data):
    size=len(data)
    length=bytes([size]) if size<128 else bytes([0x80+(size.bit_length()+7)//8])+size.to_bytes((size.bit_length()+7)//8,'big')
    return bytes.fromhex(tag)+length+data


def dg3(records, subtypes=None, issuer=None):
    subtypes=[9]*len(records) if subtypes is None else subtypes
    templates=[]
    for raw,subtype in zip(records,subtypes,strict=True):
        header=bytes.fromhex('8101088201')+bytes([subtype])+bytes.fromhex('8702010188020007')
        templates.append(tlv('7f60',tlv('a1',header)+tlv('5f2e',raw)))
    group=tlv('7f61',tlv('02',bytes([len(records)]))+b''.join(templates))
    return tlv('63',group+(tlv('53',issuer) if issuer is not None else b''))


def png():
    def chunk(kind,body):
        return struct.pack('>I',len(body))+kind+body+struct.pack('>I',zlib.crc32(kind+body))
    return b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',2,2,8,0,0,0,0))+chunk(b'IDAT',zlib.compress(b'\0\0\x40\0\x80\xff'))+chunk(b'IEND',b'')


def build():
    cases=[]
    def add(identifier,raw,reason='accept',operation='record',compression=2,depth=8):
        cases.append(dict(id=identifier,operation=operation,compression=compression,depth=depth,input_hex=raw.hex(),reason=reason))
    base=record()
    for compression,payload in [(0,b'\0\x40\x80\xff'),(1,b'\0\x40\x80\xff'),
                                (2,b'\xff\xa0synthetic'),
                                (3,(ROOT/'vectors/positive/displayed_gray.jpg').read_bytes()),
                                (4,(ROOT/'vectors/positive/displayed_gray.j2k').read_bytes()),
                                (5,png())]:
        raw=record([image(payload)],compression=compression)
        add(f'encoding_{compression}',raw,compression=compression)
        add(f'image_encoding_{compression}',raw[32:],operation='image',compression=compression)
    for name,offset,valid,reason in [
        ('position',36,set(range(11))|{13,14,15}|set(range(20,37)),'position'),
        ('quality',39,set(range(101))|{254,255},'quality'),
        ('impression',40,{0,1,2,3,7,8,9},'impression'),
        ('compression',29,set(range(6)),'compression'),
        ('units',19,{1,2},'scale_units'),
        ('depth',28,{8},'depth'),
        ('views',37,{1},'views'),
        ('view_number',38,{1},'views')]:
        for value in range(256):
            raw=bytearray(base);raw[offset]=value
            expected='accept' if value in valid else reason
            if name=='compression' and value in valid and value!=2:
                expected='image_length' if value in (0,1) else 'image_encoding'
            add(f'{name}_{value}',bytes(raw),expected)
    for length in range(len(base)):
        add(f'prefix_{length}',base[:length], 'truncated' if length<32 else 'record_length')
    for value in [0,1,31,32,len(base)-1,len(base)+1,2**32,2**48-1]:
        raw=bytearray(base);raw[8:14]=value.to_bytes(6,'big');add(f'record_length_{value}',raw,'record_length')
    for value in [0,1,13,14,15,2**16,2**31-1,2**32-1]:
        raw=bytearray(base);raw[32:36]=value.to_bytes(4,'big')
        add(f'image_length_{value}',raw,'image_length' if value<=14 else 'truncated' if value>len(base)-32 else 'image_encoding')
    for offset in [30,31,45]:
        raw=bytearray(base);raw[offset]=1;add(f'reserved_{offset}',raw,'reserved')
    for offset in [0,4]:
        raw=bytearray(base);raw[offset]^=1;add(f'magic_{offset}',raw,'identifier' if offset==0 else 'version')
    for device in [1,4095,4096,65535]:add(f'device_{device}',record(device=device),'accept' if device<4096 else 'capture_device')
    for level in [0,10,20,30,31,35,40,41,42,65535]:add(f'acquisition_{level}',record(level=level),'accept' if level in (10,20,30,31,35,40,41) else 'acquisition_level')
    for offset in [20,22,24,26]:
        raw=bytearray(base);raw[offset:offset+2]=b'\0\0';add(f'zero_resolution_{offset}',raw,'resolution')
    raw=bytearray(base);raw[24:26]=(501).to_bytes(2,'big');add('upsampled_resolution',raw,'resolution')
    for offset in [41,43]:
        for value,reason in [(0,'dimensions'),(8193,'dimension_limit'),(65535,'dimension_limit')]:
            raw=bytearray(base);raw[offset:offset+2]=value.to_bytes(2,'big');add(f'dimension_{offset}_{value}',raw,reason)
    raw=bytearray(base);raw[41:45]=struct.pack('>HH',8192,8192);add('pixel_limit',raw,'dimension_limit')
    for depth in range(1,17):
        level=10 if depth<3 else 20 if depth<8 else 30
        for compression in [0,1]:
            length=(4*depth+7)//8 if compression==1 else 4*(2 if depth>8 else 1)
            add(f'raw_{compression}_depth_{depth}',record([image(bytes(length))],compression=compression,depth=depth,level=level))
    add('raw_pixel_outside_depth',record([image(b'\x02'*4)],compression=0,depth=1,level=10),'pixel_value')
    add('raw_wide_pixel_outside_depth',record([image(b'\xff\xff'*4)],compression=0,depth=9),'pixel_value')
    add('two_fingers',record([image(position=2),image(position=7)]))
    add('two_views',record([image(count=2,number=1),image(count=2,number=2)]))
    add('duplicate_view',record([image(count=2),image(count=2)]),'views')
    add('disagreeing_views',record([image(count=1),image(count=2,number=2)]),'views')
    add('incomplete_views',record([image(count=2)]),'views')
    add('zero_image_count',record([]),'image_count')
    add('maximum_views',record([image(count=255,number=i)for i in range(1,256)]))
    raw=bytearray(base);raw[18]=2;add('image_count_exceeds_body',raw,'record_length')
    add('unconsumed_suffix',base+b'\0','record_length')
    # Standalone image lengths have their own exact-consumption contract.
    for length in range(len(base)-32):add(f'image_prefix_{length}',base[32:32+length],'truncated' if length<14 else 'image_length',operation='image')
    return dict(schema_version=1,data_class='public_synthetic_finger_records',cases=cases)


def artifacts():
    corpus=build();base=record()
    return {'cases.json':(json.dumps(corpus,indent=2)+'\n').encode(),
            'single_fir.bin':base,'two_finger_dg3.bin':dg3([base,record([image(position=7)])],[9,10]),
            'empty_dg3.bin':dg3([],issuer=b'public synthetic issuer nonce')}


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--check',action='store_true');args=parser.parse_args()
    files=artifacts();files['SHA256SUMS']=''.join(f'{hashlib.sha256(data).hexdigest()}  {name}\n'for name,data in files.items()).encode()
    if args.check:
        if any(not (DEST/name).is_file()or(DEST/name).read_bytes()!=data for name,data in files.items()):raise SystemExit('FINGER_VECTORS_DIFFER')
        print('FINGER_VECTORS_MATCH')
    else:
        for name,data in files.items():(DEST/name).write_bytes(data)
        print('FINGER_VECTORS_WRITTEN')


if __name__=='__main__':main()
