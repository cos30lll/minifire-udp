#!/usr/bin/env python3
"""只读反汇编：标注 SDK 函数名及 metadata 使用槽；绝不执行待分析代码。"""
from pathlib import Path
import struct,json,sys,bisect,re
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
ROOT=Path(__file__).resolve().parents[2]
b=bytearray((ROOT/'中间文件/libil2cpp.relocated.so').read_bytes())
# 仅解码反汇编内存副本，不输出可运行 SO。代码周期边缘 XOR 0x3e。
xor=bytes(x^0x3e for x in range(256))
for base in range(0x1b20000,0x6470000,0x10000):
    for start,end in [(base,base+0x2000),(base+0xe000,base+0x10000)]:
        start=max(start,0x1b2c8f0);end=min(end,0x6461954)
        if end>start:b[start:end]=b[start:end].translate(xor)
# 仅覆盖本次已由原生调用目标和签名校准的重排页。
page_map={0x278e000:0x274e000,0x1ece000:0x1efe000,0x47fe000:0x482e000,0x28a0000:0x2840000,0x53ce000:0x53fe000, # v0.14/15已校准页，见主教程
0x2f1e000:0x2ebe000, # Tp2GetReportData2 与无参 tss_get_report_data2 的原生包装链
          0x2e30000:0x2de0000, # AntiCheatACE GetAceData2ForDamage -> fetchAceData2Raw, 见Data2来源校准证据
          0x1e90000:0x1e50000, # ParseWeaponParts -> GetWeaponPartByUniqueId、逆向编码入口与System.Array.Copy共同校准
          0x1f90000:0x1f50000, # GetCurShootIndex/UseIndex 双getter、reset与processModelShotData多入口共同校准
          0x2180000:0x21b0000,0x3400000:0x3430000,0x320e000:0x31ce000,
          0x22d0000:0x2300000,0x22ce000:0x22fe000}
original=(ROOT/'libil2cpp.so').read_bytes()
for dst,src in page_map.items():b[dst:dst+0x2000]=original[src:src+0x2000].translate(xor)
script=json.loads((ROOT/'SDK/script.json').read_text())
methods={}
for x in script['ScriptMethod']:
    methods.setdefault(x['Address'],[]).append(x['Name'])
meta={x['Address']:x for key in ['ScriptMetadata','ScriptMetadataMethod'] for x in script[key]}
addresses=sorted(methods)
md=(ROOT/'中间文件/global-metadata.recovered.dat').read_bytes()
def off(a):return a if a<0x7f19aa8 else a-0x10000
def annotate_slot(addr):
    if addr in meta:return str(meta[addr].get('Name',''))
    try:v=struct.unpack_from('<Q',b,off(addr))[0]
    except struct.error:return ''
    if v in meta:return str(meta[v].get('Name',''))
    if 0x7f29aa8<=v<0x88d0000:
        try:
            v2=struct.unpack_from('<Q',b,off(v))[0]
            if v2 in meta:return str(meta[v2].get('Name',''))
            if v2&1:v=v2
        except struct.error:pass
    if v&1:
        usage=v>>29&7;idx=v>>1&0xfffffff
        if usage==5 and idx<45226:
            n,p=struct.unpack_from('<II',md,0x100+idx*8)
            if idx<480 or idx>=2528:
                if n<10000 and p+n<=1400120:
                    return 'StringLiteral '+repr(md[0x58650+p:0x58650+p+n].decode('utf-8',errors='replace'))
        return f'metadata_usage={usage} index={idx}'
    return ''
cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
cs.detail=True
regs={}
for arg in sys.argv[1:]:
    parts=arg.split(':');start=int(parts[0],16)
    if len(parts)>1:size=int(parts[1],0)
    else:
        ix=bisect.bisect_right(addresses,start)
        size=min((addresses[ix]-start if ix<len(addresses) else 0x400),0x3000)
    print('\n###',hex(start),methods.get(start,['UNKNOWN']), 'size',hex(size))
    regs={}
    for i in cs.disasm(b[off(start):off(start)+size],start):
        previous_regs=regs.copy()
        comment=''
        if i.mnemonic in ('bl','b') and i.op_str.startswith('#0x'):
            dest=int(i.op_str[1:],16)
            if dest in methods:comment=' | '.join(methods[dest][:3])
        if i.mnemonic in ('adrp','adr'):
            rd,imm=i.op_str.split(', ');regs[rd]=int(imm[1:],16)
        elif i.mnemonic=='ldr':
            mat=re.match(r'(x\d+), \[(x\d+)(?:, #(-?0x[0-9a-f]+|\d+))?\]$',i.op_str)
            if mat and mat[2] in regs:
                addr=regs[mat[2]]+int(mat[3] or '0',0)
                comment+=' '+hex(addr)+' '+annotate_slot(addr)
        elif i.mnemonic=='add':
            mat=re.match(r'(x\d+), (x\d+), #(0x[0-9a-f]+|\d+)$',i.op_str)
            if mat and mat[2] in regs:regs[mat[1]]=regs[mat[2]]+int(mat[3],0)
        # 寄存器被写入后必须清除旧页基址，避免把对象字段误标成全局字符串。
        for reg in i.regs_access()[1]:
            reg_name=i.reg_name(reg)
            if reg_name.startswith('w'):reg_name='x'+reg_name[1:]
            if i.mnemonic in ('adrp','adr') and i.op_str.startswith(reg_name+','):
                continue
            if i.mnemonic=='add' and i.op_str.startswith(reg_name+','):
                match=re.match(r'(x\d+), (x\d+), #(0x[0-9a-f]+|\d+)$',i.op_str)
                if match and match[2] in previous_regs:
                    continue
            regs.pop(reg_name,None)
        if i.mnemonic in ('bl','blr'):
            for n in range(19):regs.pop('x'+str(n),None)
        print(f'0x{i.address:x}: {i.mnemonic:8s} {i.op_str:48s}'+(' ; '+comment if comment.strip() else ''))