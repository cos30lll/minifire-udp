#!/usr/bin/env python3
"""静态应用 ELF RELA 到内存副本，并检查注册表与模块布局。"""
from pathlib import Path
import struct, json, collections
ROOT = Path(__file__).resolve().parents[1]
b = bytearray((ROOT / 'libil2cpp.so').read_bytes())
segments = [struct.unpack_from('<IIQQQQQQ', b, 64+i*56)
            for i in range(struct.unpack_from('<H', b, 56)[0])]
def vaoff(addr):
    for t, flags, off, va, pa, size, memsize, align in segments:
        if t == 1 and va <= addr < va + size:
            return off + addr - va
    raise ValueError(hex(addr))
def q(addr):
    return struct.unpack_from('<Q', b, vaoff(addr))[0]
counts = collections.Counter()
for pos in range(0x2e100, 0x2e100+20777616, 24):
    addr, info, addend = struct.unpack_from('<QQq', b, pos)
    typ = info & 0xffffffff
    if typ == 1027:
        value = addend
    elif typ == 257:
        sym = info >> 32
        value = struct.unpack_from('<Q', b, 0x1a5b0+sym*24+8)[0] + addend
    else:
        continue
    try:
        struct.pack_into('<Q', b, vaoff(addr), value & ((1<<64)-1))
        counts[typ] += 1
    except ValueError:
        counts['unmapped'] += 1
print('RELOCATIONS', counts)
# .rodata 周期性加密区：每个 64KiB 中 [0x3000,0x7000) XOR 0x3e。
# 模块名称的原始指针、名称内容及各程序集的方法数共同校准块重排。
original = bytes(b)
xor = bytes(i ^ 0x3e for i in range(256))
for base in range(0x6460000, 0x6b80000, 0x10000):
    off, end = base+0x3000, min(base+0x7000, 0x6b7881d)
    b[off:end] = original[off:end].translate(xor)
# 40 个泛型表边界及 18 个受影响模块名称共同确认同一 8 块周期排列。
# 目的块索引 -> 加密文件来源块索引；末尾不足一组的块不套用排列。
permutation = [5, 4, 6, 3, 7, 1, 0, 2]
swaps = {base+i:base+src for base in range(0x647,0x6b7,8)
         for i,src in enumerate(permutation)}
expected = json.loads((ROOT/'日志/GenericBlockMap.json').read_text())
assert all(swaps[int(dst,16)] == int(src,16) for dst,src in expected.items())
restored = bytes(b)
for dst, src in swaps.items():
    b[(dst<<16)+0x3000:(dst<<16)+0x7000] = restored[(src<<16)+0x3000:(src<<16)+0x7000]
print('KNOWN RODATA BLOCK MAP', {hex(k):hex(v) for k,v in swaps.items()})
md = (ROOT/'中间文件/global-metadata.recovered.dat').read_bytes()
names = []
for i in range(114):
    n = struct.unpack_from('<I', md, 0x1183f94+i*40)[0]+0x1ae388
    names.append(md[n:md.index(0,n)].decode())
names.sort()
for i in range(114):
    p = q(0x886dde8+i*8)
    vals = struct.unpack_from('<18Q', b, vaoff(p))
    try:
        n = vaoff(vals[0]); name = bytes(b[n:b.index(0,n)])
    except (ValueError,IndexError):
        name = b'INVALID'
    print(i, names[i], hex(p), 'name=',repr(name[:72]), 'counts=', vals[1],vals[3],vals[6],vals[8],vals[10])
    if vals[1] > 200000 or vals[8] > 200000 or vals[10] > 1000000:
        print('INVALID COUNTS', [hex(v) for v in vals])
(ROOT/'中间文件/libil2cpp.relocated.so').write_bytes(b)