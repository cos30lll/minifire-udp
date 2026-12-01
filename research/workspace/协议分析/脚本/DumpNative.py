#!/usr/bin/env python3
"""只读反汇编 APK 中的普通 ARM64 ELF；不加载/执行样本，不访问进程或网络。"""
from pathlib import Path
import sys, struct
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

def main():
    path=Path(sys.argv[1]);raw=path.read_bytes()
    if raw[:6]!=b'\x7fELF\x02\x01':raise ValueError('仅接受 little-endian ELF64')
    phoff,shoff=struct.unpack_from('<QQ',raw,32)
    phsize,phnum,shsize,shnum=struct.unpack_from('<HHHH',raw,54)
    loads=[]
    for j in range(phnum):
        p=struct.unpack_from('<IIQQQQQQ',raw,phoff+j*phsize)
        if p[0]==1:loads.append((p[3],p[2],p[5]))
    sections=[struct.unpack_from('<IIQQQQIIQQ',raw,shoff+j*shsize) for j in range(shnum)]
    syms={}
    for s in sections:
        if s[1] not in (2,11):continue
        strings=sections[s[6]];text=raw[strings[4]:strings[4]+strings[5]]
        for p in range(s[4],s[4]+s[5],s[9]):
            name,info,other,index,value,size=struct.unpack_from('<IBBHQQ',raw,p)
            if value:syms[value]=text[name:text.index(0,name)].decode(errors='replace')
    cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    for spec in sys.argv[2:]:
        a,n=spec.split(':');a=int(a,16);n=int(n,0)
        offset=next(o+a-v for v,o,z in loads if v<=a and a+n<=v+z)
        print('\n###',hex(a),syms.get(a,''),'size',hex(n))
        for ins in cs.disasm(raw[offset:offset+n],a):
            note=''
            if ins.mnemonic in ('b','bl') and ins.op_str.startswith('#0x'):note=syms.get(int(ins.op_str[1:],16),'')
            print(f'0x{ins.address:x}: {ins.mnemonic:8s} {ins.op_str:48s}'+(' ; '+note if note else ''))
if __name__=='__main__':main()