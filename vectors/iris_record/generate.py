# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Independent ISO first-edition IIR wire examples; no implementation outputs."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import struct
DEST=Path(__file__).resolve().parent
ROOT=DEST.parents[1]

def image(payload=b'\xff\xd8\xffsynthetic',number=1,quality=100,rotation=65535,uncertainty=65535):
    return struct.pack('>HBHHI',number,quality,rotation,uncertainty,len(payload))+payload

def subtype(images=None,eye=1):
    images=[image()]if images is None else images
    return struct.pack('>BH',eye,len(images))+b''.join(images)

def record(eyes=None,properties=0x15,format=6,width=0,height=0,depth=8,transform=0,device=0,diameter=0,identifier=bytes(16)):
    eyes=[subtype()]if eyes is None else eyes
    body=b''.join(eyes)
    return b'IIR\0' + b'010\0'+struct.pack('>IHBHHHHHHBB',45+len(body),device,len(eyes),45,properties,diameter,format,width,height,depth,transform)+identifier+body

def tlv(tag,data):
    n=len(data);w=(n.bit_length()+7)//8
    size=bytes([n])if n<128 else bytes([128+w])+n.to_bytes(w,'big')
    return bytes.fromhex(tag)+size+data

def dg4(records,sides=None,formats=None,issuer=None):
    sides=[1]*len(records)if sides is None else sides
    formats=[9]*len(records)if formats is None else formats
    bits=[]
    for raw,side,format in zip(records,sides,formats,strict=True):
        h=bytes.fromhex('8101108201')+bytes([side])+bytes.fromhex('870201018802')+format.to_bytes(2,'big')
        bits.append(tlv('7f60',tlv('a1',h)+tlv('5f2e',raw)))
    group=tlv('7f61',tlv('02',bytes([len(records)]))+b''.join(bits))
    return tlv('76',group+(tlv('53',issuer)if issuer is not None else b''))

def build():
    rows=[]
    def add(id,raw,reason='accept',coordinates='rectilinear',operation='record'):
        rows.append(dict(id=id,operation=operation,coordinates=coordinates,input_hex=raw.hex(),reason=reason))
    base=record()
    for format in [2,4,6,8,10,12,14,16]:
        if format in [2,4]:payload=bytes(4*(1 if format==2 else 3))
        elif format in [6,8]:payload=(ROOT/('vectors/positive/displayed_gray.jpg'if format==6 else 'vectors/positive/displayed_rgb.jpg')).read_bytes()
        elif format in [10,12]:payload=b'\xff\xd8\xff\xf7synthetic'
        else:payload=(ROOT/('vectors/positive/displayed_gray.j2k'if format==14 else 'vectors/positive/displayed_rgb.jp2')).read_bytes()
        add(f'encoding_{format}',record([subtype([image(payload)])],format=format,width=2,height=2))
    for coordinate in ['rectilinear','polar']:
        for value in range(512):
            reason='accept'
            if value&3==3 or (value>>2)&3==3:reason='properties'
            elif coordinate=='rectilinear'and value&0x1c0:reason='properties'
            elif coordinate=='polar'and(value&3==2 or(value>>2)&3==2):reason='properties'
            add(f'properties_{coordinate}_{value}',record(properties=value,format=10),reason,coordinate)
    for field,offset,valid,reason in [('quality',50,set(range(101))|{253,254,255},'quality'),('eye',45,{0,1,2},'eye'),('transform',28,{0},'properties'),('depth',27,{0}|set(range(8,256)),'depth')]:
        for value in range(256):
            raw=bytearray(base);raw[offset]=value;add(f'{field}_{value}',raw,'accept'if value in valid else reason)
    for format in list(range(257))+[65535]:
        raw=bytearray(base);raw[21:23]=format.to_bytes(2,'big')
        expected='format'
        if format in [2,4]:expected='dimensions'
        elif format in [6,8,10,12]:expected='accept'
        elif format in [14,16]:expected='image_encoding'
        add(f'format_{format}',raw,expected)
    for length in range(len(base)):add(f'prefix_{length}',base[:length],'truncated'if length<45 else 'record_length')
    for value in [0,1,44,45,len(base)-1,len(base)+1,2**31,2**32-1]:
        raw=bytearray(base);raw[8:12]=value.to_bytes(4,'big');add(f'record_length_{value}',raw,'record_length')
    for value in [0,1,2,11,2**31-1,2**32-1]:
        raw=bytearray(base);raw[55:59]=value.to_bytes(4,'big');add(f'image_length_{value}',raw,'image_length'if value==0 else 'image_encoding'if value<=2 else 'truncated'if value>len(base)-59 else 'eye_count')
    for value in [0,1,44,46,65535]:
        raw=bytearray(base);raw[15:17]=value.to_bytes(2,'big');add(f'header_length_{value}',raw,'header_length')
    for value in [0,3,255]:
        raw=bytearray(base);raw[14]=value;add(f'eye_count_{value}',raw,'eye_count')
    for value in [0,2,1024,1025,65535]:
        raw=bytearray(base);raw[46:48]=value.to_bytes(2,'big');add(f'image_count_{value}',raw,'truncated'if value==2 else 'image_count'if value<=1024 else 'image_limit')
    for value in [0,2,65535]:
        raw=bytearray(base);raw[48:50]=value.to_bytes(2,'big');add(f'sequence_{value}',raw,'sequence')
    for value in [0,1,32767,32768,65534,65535]:
        add(f'rotation_{value}',record([subtype([image(rotation=value)])]))
        add(f'uncertainty_{value}',record([subtype([image(rotation=0,uncertainty=value)])]),'rotation'if value==0 else 'accept')
    add('polar_marked_lossy_jpeg',record(properties=0x40),'properties','polar')
    add('unknown_angle_known_uncertainty',record([subtype([image(uncertainty=1)])]),'rotation')
    add('polar_measured_angle',record([subtype([image(rotation=1)])],properties=0), 'rotation','polar')
    for bit in range(9,16):add(f'reserved_{bit}',record(properties=1<<bit),'reserved')
    for offset in [0,4]:
        raw=bytearray(base);raw[offset]^=1;add(f'magic_{offset}',raw,'identifier'if offset==0 else 'version')
    for id,identifier,reason in [('none',bytes(16),'accept'),('ascii_zero',b'0'*16,'accept'),('serial',b'D123'+bytes(12),'accept'),('mac',b'M00c04f1b7ecf'+bytes(3),'accept'),('processor',b'Pprocessor-12345','accept'),('bad_kind',b'X'+bytes(15),'device_identifier'),('non_ascii',b'D'+bytes([255])+bytes(14),'device_identifier')]:add('identifier_'+id,record(identifier=identifier),reason)
    for d in [0,1,4095,4096,65535]:add(f'device_{d}',record(device=d))
    for format in [2,4]:
        for depth in [8,9,12,16,24,32,64,128,255]:
            payload=bytes(4*(1 if format==2 else 3)*((depth+7)//8))
            add(f'raw_{format}_depth_{depth}',record([subtype([image(payload)])],format=format,width=2,height=2,depth=depth))
    add('raw_length_mismatch',record(format=2,width=2,height=2),'image_length')
    for field,offset in [('width',23),('height',25)]:
        for value in [8193,65535]:
            raw=bytearray(base);raw[offset:offset+2]=value.to_bytes(2,'big');add(f'{field}_{value}',raw,'dimension_limit')
    add('pixel_limit',record(width=8192,height=8192),'dimension_limit')
    add('two_eyes',record([subtype(eye=1),subtype(eye=2)]))
    add('two_eyes_reversed',record([subtype(eye=2),subtype(eye=1)]))
    add('duplicate_eye',record([subtype(),subtype()]),'eye')
    add('unknown_and_known_eye',record([subtype(eye=0),subtype()]),'eye')
    add('two_images',record([subtype([image(number=1),image(number=2)])]))
    add('reversed_images',record([subtype([image(number=2),image(number=1)])]))
    add('duplicate_image',record([subtype([image(),image()])]),'sequence')
    add('maximum_images',record([subtype([image(number=n)for n in range(1,1025)])]))
    add('too_many_images',record([subtype([image(number=n)for n in range(1,1026)])]),'image_limit')
    add('aggregate_image_limit',record([subtype([image(number=n)for n in range(1,514)],eye=side)for side in [1,2]]),'image_limit')
    add('unconsumed_suffix',base+b'\0','record_length')
    raw=bytearray(base+b'\0');raw[8:12]=len(raw).to_bytes(4,'big');add('included_suffix',raw,'eye_count')
    return dict(schema_version=1,data_class='public_synthetic_iris_records',cases=rows)

def artifacts():
    return {'cases.json':(json.dumps(build(),indent=2)+'\n').encode(),'single_iir.bin':record(),'two_eye_dg4.bin':dg4([record(),record([subtype(eye=2)])],[1,2]),'empty_dg4.bin':dg4([],issuer=b'public synthetic issuer nonce')}

def main():
    p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');args=p.parse_args()
    files=artifacts();files['SHA256SUMS']=''.join(f'{hashlib.sha256(v).hexdigest()}  {k}\n'for k,v in files.items()).encode()
    if args.check:
        if any(not(DEST/k).is_file()or(DEST/k).read_bytes()!=v for k,v in files.items()):raise SystemExit('IRIS_VECTORS_DIFFER')
        print('IRIS_VECTORS_MATCH')
    else:
        for k,v in files.items():(DEST/k).write_bytes(v)
        print('IRIS_VECTORS_WRITTEN')

if __name__=='__main__':main()
