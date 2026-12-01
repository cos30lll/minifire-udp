#!/usr/bin/env python3
"""只读扫描 ARM64 ADRP 引用，并反汇编 metadata 文件名的引用点。"""
from pathlib import Path
import struct
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
ROOT = Path(__file__).resolve().parents[1]
b = (ROOT / 'libil2cpp.so').read_bytes()
cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
target = b.find(b'global-metadata.dat')
print('metadata filename', hex(target))
for pc in range(0x14023c0, 0x6461954, 4):
    w = struct.unpack_from('<I', b, pc)[0]
    if w & 0x9f000000 not in (0x10000000, 0x90000000):
        continue
    imm = ((w >> 5 & 0x7ffff) << 2) | (w >> 29 & 3)
    if imm & 0x100000:
        imm -= 0x200000
    adr = w & 0x9f000000 == 0x10000000
    addr = pc + imm if adr else (pc & ~4095) + (imm << 12)
    if adr:
        if addr != target:
            continue
    else:
        if addr != target & ~4095:
            continue
        rd = w & 31
        found = False
        for j in range(pc+4, pc+24, 4):
            nw = struct.unpack_from('<I', b, j)[0]
            if nw & 0xffc00000 == 0x91000000 and (nw >> 5 & 31) == rd and (nw >> 10 & 4095) == (target & 4095):
                found = True
        if not found:
            continue
    print('\nEXACT REFERENCE', hex(pc))
    for i in cs.disasm(b[max(pc-32,0):pc+160], max(pc-32,0)):
        print(f'0x{i.address:x}: {i.mnemonic} {i.op_str}')
needle = struct.pack('<Q', target)
at = b.find(needle)
while at >= 0:
    print('filename pointer at', hex(at))
    at = b.find(needle, at+1)