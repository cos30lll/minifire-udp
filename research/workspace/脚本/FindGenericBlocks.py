#!/usr/bin/env python3
"""静态推导被重排的泛型方法表块：依赖排序、边界和有效索引，不执行样本。"""
from pathlib import Path
import struct,json
ROOT=Path(__file__).resolve().parents[1]
raw=(ROOT/'libil2cpp.so').read_bytes()
xor=bytes(i^0x3e for i in range(256))
blocks={src:raw[(src<<16)+0x3000:(src<<16)+0x7000].translate(xor)
        for src in range(0x647,0x6b8)}
result={}
for dst in range(0x65b,0x683):
    start=(dst<<16)+0x3000
    prev=struct.unpack_from('<i',raw,start-16)[0]
    nex=struct.unpack_from('<i',raw,start+0x4000)[0]
    candidates=[]
    for src,data in blocks.items():
        vals=list(struct.iter_unpack('<4i',data))
        if not prev<vals[0][0]<vals[-1][0]<nex:
            continue
        good=all(prev<x[0]<nex and 0<=x[1]<139482 and -1<=x[2]<21131 and -1<=x[3]<139482 for x in vals)
        ordered=all(a[0]<b[0] for a,b in zip(vals,vals[1:]))
        if good and ordered:candidates.append(src)
    print(hex(dst),'boundary',prev,nex,'candidate',[hex(x) for x in candidates])
    if len(candidates)==1:result[hex(dst)]=hex(candidates[0])
(ROOT/'日志/GenericBlockMap.json').write_text(json.dumps(result,indent=2))
print('unique',len(result),'of',0x683-0x65b)