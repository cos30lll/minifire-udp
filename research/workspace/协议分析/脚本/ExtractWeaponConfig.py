#!/usr/bin/env python3
"""只读提取固定APK武器配置及LuaJIT常量；不执行Lua/游戏代码。"""
from pathlib import Path
import struct,json,hashlib,hmac
from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes
ROOT=Path(__file__).resolve().parents[2]
class Reader:
    def __init__(self,b):self.b=b;self.p=0
    def u(self):
        n=s=0
        while True:
            c=self.b[self.p];self.p+=1;n|=(c&127)<<s;s+=7
            if c<128:return n
    def take(self,n):
        b=self.b[self.p:self.p+n]
        if len(b)!=n:raise ValueError('short')
        self.p+=n;return b
    def number(self,lo=None):
        lo=self.u() if lo is None else lo;hi=self.u();return struct.unpack('<d',struct.pack('<II',lo,hi))[0]
    def value(self):
        t=self.u()
        if t>=5:return self.take(t-5).decode('utf-8')
        if t==0:return None
        if t==1:return False
        if t==2:return True
        if t==3:
            n=self.u();return n-0x100000000 if n&0x80000000 else n
        if t==4:return self.number()
        raise ValueError('table tag')
    def table(self):
        na,nh=self.u(),self.u();a=[self.value() for _ in range(na)];h=[]
        for _ in range(nh):h.append([self.value(),self.value()])
        return {'array':a,'hash':h}
def shift(s,n):
    out=b''
    while len(out)<n:
        s^=(s<<13)&0xffffffff;s^=s>>17;s^=(s<<5)&0xffffffff;out+=struct.pack('<I',s)
    return out[:n]
def decrypt(raw):
    md=(ROOT/'中间文件/global-metadata.recovered.dat').read_bytes()
    a=md[0xb5bd90:0xb5bdb0];b=md[0xb5be1c:0xb5be3c]
    assert hashlib.sha256(a).hexdigest()=='7c792782bc50e70e01cb5d204721bea80ac1c20b82537429e6a4975fdfd56ce7'
    assert hashlib.sha256(b).hexdigest()=='9ef897043467ec4429b07b2f614a2ac91aba92c7fec42e68cedad89127cbac50'
    a=bytes(x^((-99*i+59)&255) for i,x in enumerate(a));b=bytes(x^255 for x in b[::-1])
    mixed=bytes(x^((y<<3|y>>5)&255) for x,y in zip(a,b))
    seed=hashlib.sha256(mixed+shift(0xbb8fe71a,32)).digest()
    key=hmac.new(seed,shift(0xaa3dde4e,8),hashlib.sha256).digest()[:16]
    if raw[:4]!=b'MFL2':raise ValueError('magic')
    dec=Cipher(algorithms.AES(key),modes.CBC(raw[4:20])).decryptor();plain=dec.update(raw[20:])+dec.finalize()
    pad=plain[-1]
    if not 1<=pad<=16 or plain[-pad:]!=bytes([pad])*pad:raise ValueError('padding')
    return plain[:-pad]
def parse(raw):
    if raw[:5]!=b'\x1bLJ\x02\x02':raise ValueError('only stripped little-endian LuaJIT2')
    r=Reader(raw);r.p=5;protos=[]
    while r.p<len(raw):
        size=r.u()
        if size==0:break
        end=r.p+size;flags,params,frame,uv=r.take(4);ng,nk,nb=r.u(),r.u(),r.u()
        bc=r.take(nb*4).hex();upvalues=r.take(uv*2).hex();kgc=[]
        for _ in range(ng):
            t=r.u()
            if t>=5:v=r.take(t-5).decode('utf-8')
            elif t==1:v=r.table()
            elif t==0:v={'child':True}
            elif t in (2,3):v={'int64':[r.u(),r.u()]}
            elif t==4:v={'complex':[r.number(),r.number()]}
            else:raise ValueError('kgc')
            kgc.append(v)
        nums=[]
        for _ in range(nk):
            v=r.u();n=v>>1
            if v&1:nums.append(r.number(n))
            else:nums.append(n-0x100000000 if n&0x80000000 else n)
        if r.p!=end:raise ValueError(f'proto consumed {r.p}, expected {end}')
        protos.append(dict(flags=flags,params=params,frame=frame,bc=bc,upvalues=upvalues,kgc=kgc,nums=nums))
    return protos
def literal_records(protos):
    """仅恢复生成配置的直线常量装载与构造器实参，不执行任意Lua指令。"""
    if len(protos)!=2:raise ValueError('expected constructor and main')
    ctor,main=protos;constants=ctor['kgc'][::-1];fields={}
    raw=bytes.fromhex(ctor['bc'])
    for at in range(0,len(raw),4):
        op,a,c,b=raw[at:at+4]
        if op==61:
            if a>=ctor['params'] or not isinstance(constants[c],str):raise ValueError('constructor field')
            fields[a]=constants[c]
    if sorted(fields)!=list(range(ctor['params'])):raise ValueError('incomplete constructor')
    names=[fields[i] for i in range(ctor['params'])];gc=main['kgc'][::-1]
    raw=bytes.fromhex(main['bc']);regs={};records=[]
    for at in range(0,len(raw),4):
        op,a,c,b=raw[at:at+4];d=c+256*b
        if op==18:regs[a]=regs.get(d)
        elif op==41:regs[a]=d-65536 if d>=32768 else d
        elif op==42:regs[a]=main['nums'][d]
        elif op==39:regs[a]=gc[d]
        elif op==52:regs[a]={'array':[],'hash':[]}
        elif op==53:regs[a]=json.loads(json.dumps(gc[d]))
        elif op==62:
            table=regs[b]
            if not isinstance(table,dict) or 'array' not in table:raise ValueError('literal table update')
            while len(table['array'])<=c:table['array'].append(None)
            table['array'][c]=regs[a]
        elif op==51:regs[a]={'constructor':True}
        elif op==66:
            if regs.get(a)!={'constructor':True} or c-1!=len(names):raise ValueError('unexpected call')
            records.append(dict(zip(names,[regs[a+i] for i in range(1,c)])))
        elif op not in (50,76):raise ValueError(f'not a literal constructor: opcode {op} at {at//4}')
    return records
if __name__=='__main__':
    from zipfile import ZipFile
    import UnityPy
    output=ROOT/'协议分析/资料/配置';output.mkdir(parents=True,exist_ok=True)
    # 只解包这三份配置，不遍历写出其他资源。
    with ZipFile(ROOT.parent/'minifire.apk') as archive:
        env=UnityPy.load(archive.read('assets/AssetBundles/android/gameconfiglua32.ab'))
    wanted={'GunWeapon','ItemConfig','GunLevel'}
    for obj in env.objects:
        if obj.type.name!='TextAsset':continue
        data=obj.read()
        if data.m_Name not in wanted:continue
        payload=data.m_Script.encode('utf-8','surrogateescape') if isinstance(data.m_Script,str) else bytes(data.m_Script)
        (output/(data.m_Name+'.bin')).write_bytes(payload)
    for name in sorted(wanted):
        p=output/name;raw=decrypt(p.with_suffix('.bin').read_bytes());p.with_suffix('.lua').write_bytes(raw)
        out=parse(raw);p.with_suffix('.json').write_text(json.dumps(out,ensure_ascii=False,indent=2))
        records=literal_records(out);p.with_suffix('.records.json').write_text(json.dumps(records,ensure_ascii=False,indent=2))
        print(name,'protos',len(out),'fields',len(records[0]),'records',len(records),'mode=static-only')