#!/usr/bin/env python3
"""交付必需的静态一致性检查，并生成程序集分卷和类型索引。"""
from pathlib import Path
import struct,json,hashlib,re,collections
ROOT=Path(__file__).resolve().parents[1]
md=(ROOT/'中间文件/global-metadata.recovered.dat').read_bytes()
so=(ROOT/'中间文件/libil2cpp.relocated.so').read_bytes()
def u32(data,pos):return struct.unpack_from('<I',data,pos)[0]
def s32(data,pos):return struct.unpack_from('<i',data,pos)[0]
def name(index):
    assert 0<=index<2791580,index
    start=0x1ae388+index
    return md[start:md.index(0,start)].decode('utf-8')
def off(va):return va if va<0x7f19aa8 else va-0x10000
def q(va):return struct.unpack_from('<Q',so,off(va))[0]
issues=[]
images=[]
for i in range(114):
    v=struct.unpack_from('<10I',md,0x1183f94+i*40)
    images.append(dict(name=name(v[0]),start=v[2],count=v[3]))
rows=[]
method_sum=field_sum=0
field_offsets=[]
thread_static_offsets=[]
for i in range(21747):
    pos=0xfb0c0c+i*88
    v=struct.unpack_from('<16i8H2I',md,pos)
    n,ns=name(v[0]),name(v[1])
    fs,ms=v[8:10];mc,pc,fc=v[16:19]
    method_sum+=mc;field_sum+=fc
    if mc and not 0<=ms<=185396-mc:issues.append(['method_range',i,ms,mc])
    if fc and not 0<=fs<=106229-fc:issues.append(['field_range',i,fs,fc])
    for j in range(mc):
        at=0x4fa8d8+(ms+j)*32
        mv=struct.unpack_from('<6i4H',md,at)
        if mv[1]!=i:issues.append(['declaring_type',i,ms+j,mv[1]])
        name(mv[0])
        if not 0<=mv[2]<67418:issues.append(['return_type',i,ms+j,mv[2]])
    ptr=q(0x87c74c0+i*8)
    for j in range(fc):
        at=0xd3e2c4+(fs+j)*12
        fv=struct.unpack_from('<3I',md,at)
        name(fv[0])
        if not 0<=fv[1]<67418:issues.append(['field_type',i,fs+j,fv[1]])
        if not ptr:issues.append(['missing_field_offsets',i])
        else:
            value=s32(so,off(ptr)+j*4)
            # IL2CPP 线程静态字段使用高位标记，不是负对象偏移或损坏。
            if value < -1 and (value & 0x7fffffff) < 0x100000:
                typ=q(0x8119620+fv[1]*8)
                attrs=u32(so,off(typ)+8)&0xffff
                if attrs&0x10:
                    thread_static_offsets.append((i,fs+j,value))
                else:issues.append(['negative_nonstatic_field_offset',i,fs+j,value])
            elif value < -1 or value>0x100000:issues.append(['field_offset',i,fs+j,value])
            field_offsets.append(value)
    rows.append((i,ns,n,mc,fc))
modules=[]
for i in range(114):
    p=q(0x886dde8+i*8);v=struct.unpack_from('<18Q',so,off(p))
    start=off(v[0]);n=so[start:so.index(0,start)].decode()
    matches=[x for x in images if x['name']==n]
    if len(matches)!=1:issues.append(['module_name',i,n])
    else:
        total=sum(rows[t][3] for t in range(matches[0]['start'],matches[0]['start']+matches[0]['count']))
        if total!=v[1]:issues.append(['module_method_count',n,total,v[1]])
    if v[8]:
        for j in range(v[8]):
            tok,start,count=struct.unpack_from('<3I',so,off(v[9])+j*12)
            if start+count>v[10]:issues.append(['rgctx_range',n,j])
    modules.append(n)
# 泛型表的唯一索引及 methodSpec 三字段检查，覆盖此前解析失败的直接原因。
seen=set()
for i in range(162848):
    v=struct.unpack_from('<4i',so,0x65b0ac0+i*16)
    if not(0<=v[0]<169508 and 0<=v[1]<139482 and -1<=v[2]<21131):issues.append(['generic_index',i,v])
    if v[0] in seen:issues.append(['generic_duplicate',i,v[0]])
    seen.add(v[0])
for i in range(169508):
    v=struct.unpack_from('<3i',so,0x6830c30+i*12)
    if not(0<=v[0]<185396 and -1<=v[1]<13046 and -1<=v[2]<13046):issues.append(['method_spec',i,v])
report=dict(images=len(images),types=len(rows),methods=method_sum,fields=field_sum,
            modules=len(modules),dummy_dll_files=len(list((ROOT/'SDK/DummyDll').glob('*.dll'))),
            field_offsets_checked=len(field_offsets),thread_static_marked_fields=len(thread_static_offsets),
            issues_count=len(issues),issues=issues[:30],
            stringliteral_status='omitted: unresolved high-entropy metadata region 0x1000..0x5000')
report['inputs']={n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in ['libil2cpp.so','global-metadata.dat']}
(ROOT/'日志/SDK检查.json').write_text(json.dumps(report,ensure_ascii=False,indent=2))
print(json.dumps(report,ensure_ascii=False,indent=2))
if issues:raise SystemExit(1)
# 按 image 起点分卷；保留 dump.cs 原有声明、顺序与 RVA/offset 注释。
s=(ROOT/'SDK/dump.cs').read_text(encoding='utf-8-sig')
markers=list(re.finditer(r'^// Namespace:.*\n',s,re.M))
# 每种类型的 Namespace 注释只有一个，先核对避免误切。
assert len(markers)==21747,len(markers)
headers=s[:markers[0].start()]
vol=ROOT/'SDK/按程序集';vol.mkdir(exist_ok=True)
index=ROOT/'SDK/类型索引.tsv'
with index.open('w') as f:
    f.write('程序集\tTypeDefIndex\t命名空间\t类型名\t方法数\t字段数\n')
    for image in images:
        start=image['start'];end=start+image['count']
        text=headers+s[markers[start].start():(markers[end].start() if end<len(markers) else len(s))]
        (vol/(image['name'][:-4]+'.cs')).write_text(text)
        for i in range(start,end):f.write('\t'.join(map(str,(image['name'],)+rows[i]))+'\n')