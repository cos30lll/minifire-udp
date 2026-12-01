#!/usr/bin/env python3
"""固定APK已有真实抓包的伤害消息只读解码。无网络、内存、写包或运行后端操作。
字段顺序依据Root实验/日志/伤害上报与序列化.asm及伤害嵌套读取与构造.asm。
EquipColorTemplete所在代码页未校准，只支持实包出现的00空前缀，非零立即拒绝。
"""
from pathlib import Path
import collections,json,math,struct,sys
ROOT=Path(__file__).resolve().parents[2]
CAPTURE=ROOT/'抓包/20261130-173426/分析'
OUT=ROOT/'协议分析/纯网络命中分析'
class Reader:
    def __init__(self,b):self.b=b;self.p=0;self.spans=[]
    def take(self,n,name):
        if n<0 or self.p+n>len(self.b):raise ValueError(f'{name}: short at {self.p}, need {n}')
        start=self.p;self.p+=n;self.spans.append(dict(field=name,offset=start,size=n));return self.b[start:self.p]
    def num(self,fmt,name):return struct.unpack('<'+fmt,self.take(struct.calcsize('<'+fmt),name))[0]
    def boolean(self,name):
        value=self.num('B',name)
        if value not in (0,1):raise ValueError(name+': invalid bool')
        return bool(value)
    def vec(self,name):
        value=struct.unpack('<fff',self.take(12,name))
        if not all(math.isfinite(x) for x in value):raise ValueError(name+': nonfinite vector')
        return list(value)
    def blob(self,name):
        n=self.num('i',name+'.length')
        if not 0<=n<=65536:raise ValueError(name+': invalid array length')
        return self.take(n,name).hex()

def mask_fields(r,mask,spec,prefix):
    result={}
    for bit,name,fmt in spec:
        result[name]=r.vec(prefix+'.'+name) if mask&(1<<bit) and fmt=='vec' else r.num(fmt,prefix+'.'+name) if mask&(1<<bit) else [0.0,0.0,0.0] if fmt=='vec' else 0
    return result

def damage(r,index):
    prefix=f'AttackInfos[{index}]'
    # 非零颜色前缀暂不猜；该serializer静态重排页尚未校准。
    color=r.num('B',prefix+'.EquipColorPrefix')
    if color!=0:raise ValueError('unsupported nonzero EquipColorTemplete prefix')
    flags=r.num('I',prefix+'.flags')
    if flags&~0x00ff03ff:raise ValueError('unknown AttackDamageInfo flag')
    d={'flags':f'0x{flags:08x}','ItemColorTemplete':{'prefix':0,'status':'observed_empty_only'}}
    d.update(mask_fields(r,flags,[(0,'SourceSubject','B'),(1,'DamageType','B'),(2,'DamageVal','f'),(3,'VictimNetPlayerId','i'),(4,'AttackerNetPlayerId','i'),(5,'ItemId','i'),(6,'SourceType','B'),(7,'HitPart','B'),(8,'VictimType','B'),(9,'FirePos','vec')],prefix))
    if not math.isfinite(d['DamageVal']):raise ValueError('nonfinite damage')
    if flags&0x10000:
        f=r.num('B',prefix+'.WeaponInfo.flags')
        if f&128:raise ValueError('weapon flags')
        d['WeaponInfo']=dict(flags=f,**mask_fields(r,f,[(0,'ExtraType','B'),(1,'HitDir','B'),(2,'KillEffect','i'),(3,'KillBroadcast','i'),(4,'ItemEpicLevel','H'),(5,'HitPos','vec'),(6,'ExtendItemId','i')],prefix+'.WeaponInfo'))
    if flags&0x20000:
        f=r.num('B',prefix+'.GunInfo.flags')
        if f&~7:raise ValueError('gun flags')
        d['GunInfo']=dict(flags=f,**mask_fields(r,f,[(0,'ThroughLevel','H'),(1,'ThroughWallLevel','H'),(2,'ShootMode','B')],prefix+'.GunInfo'))
    if flags&0x40000:
        u={'IsUseAttack':r.boolean(prefix+'.UniqueInfo.IsUseAttack')}
        f=r.num('B',prefix+'.UniqueInfo.range_flags')
        # reader低2位首先读ShootIndex，其次UseIndex，再ServerTime/ClientTime。
        for shift,name in [(0,'ShootIndex'),(2,'UseIndex'),(4,'ServerTime'),(6,'ClientTime')]:
            size=(0,1,2,4)[(f>>shift)&3]
            u[name]=int.from_bytes(r.take(size,prefix+'.UniqueInfo.'+name),'little') if size else 0
        d['UniqueInfo']=u
    d['hasClientInfo']=bool(flags&0x80000) # flag only，没有独立client体读取。
    if flags&0x100000:
        f=r.num('B',prefix+'.VerifiInfo.flags')
        v=mask_fields(r,f,[(0,'Index','I'),(1,'FromPos','vec'),(2,'ToPos','vec'),(3,'Val1','H'),(4,'OriginItemId','I'),(5,'ItemUniqueId','I')],prefix+'.VerifiInfo')
        v['IsThirdPerson']=r.boolean(prefix+'.VerifiInfo.IsThirdPerson') if f&64 else False
        if f&128:
            v['Data2']=r.blob(prefix+'.VerifiInfo.Data2')
            v['Data2_status']='opaque; meaning/integrity not established'
        d['VerifiInfo']=dict(flags=f,**v)
    if flags&0x200000:
        f=r.num('B',prefix+'.GunVerifiInfo.flags')
        if f&~1:raise ValueError('gun verify flags')
        d['GunVerifiInfo']=dict(flags=f,FireDirection=r.vec(prefix+'.GunVerifiInfo.FireDirection') if f&1 else [0.0]*3)
    if flags&0x400000:
        f=r.num('B',prefix+'.OtherInfo.flags')
        if f&~7:raise ValueError('other flags')
        o=mask_fields(r,f,[(0,'ItemNetId','i'),(1,'HitPartIndex','B')],prefix+'.OtherInfo')
        if f&4:
            size=r.num('i',prefix+'.OtherInfo.AttachBuffers.length')
            if not 0<=size<=4096:raise ValueError('attach length')
            o['AttachBuffers']=[r.num('H',prefix+'.OtherInfo.AttachBuffers') for _ in range(size)]
        d['OtherInfo']=dict(flags=f,**o)
    if flags&0x800000:
        f=r.num('B',prefix+'.ResInfo.flags')
        if f&~63:raise ValueError('result flags')
        # 实reader不写ReallyDamageVal与DeathReason；不能按内存结构机械读取。
        v={}
        for bit,name,fmt in [(0,'IsDead','bool'),(1,'AttackRes','B'),(2,'FinalDamageVal','f'),(3,'IsBrokenArmor','bool'),(4,'BrokenArmorLevel','B'),(5,'DamageFlowShowType','B')]:
            v[name]=r.boolean(prefix+'.ResInfo.'+name) if f&(1<<bit) and fmt=='bool' else r.num(fmt,prefix+'.ResInfo.'+name) if f&(1<<bit) else False if fmt=='bool' else 0
        d['ResInfo']=dict(flags=f,**v)
    return d

def decode(x):
    r=Reader(bytes.fromhex(x['body_hex']));name=x['type']
    source=r.num('H','fromPlayerNetId') if name.startswith('Client') else None
    count=r.num('i','AttackInfos.length') if name=='ClientAttackDamageSetMessage' else 1
    if not 0<=count<=1024:raise ValueError('set length')
    result=dict(fromPlayerNetId=source,AttackInfos=[damage(r,i) for i in range(count)])
    if r.p!=len(r.b):raise ValueError(f'trailing {len(r.b)-r.p} bytes at {r.p}')
    result['consumed']=r.p;result['field_spans']=r.spans
    return result

def main():
    OUT.mkdir(exist_ok=True)
    rows=[json.loads(l) for l in (CAPTURE/'子弹与伤害消息.jsonl').open()]
    chosen=[x for x in rows if x['type'] in ('AttackDamageInfo','ClientAttackDamageMessage','ClientAttackDamageSetMessage')]
    decoded=[];errors=[]
    for x in chosen:
        try:decoded.append(dict(x,decoded=decode(x)))
        except (ValueError,struct.error) as e:errors.append(dict(file=x['file'],record=x['record'],type=x['type'],error=str(e),body_hex=x['body_hex']))
    (OUT/'伤害消息_只读解码.jsonl').write_text(''.join(json.dumps(x,ensure_ascii=False)+'\n' for x in decoded))
    summary=dict(scope='only offline existing capture; no network or process access',messages=len(chosen),decoded=len(decoded),attacks=sum(len(x['decoded']['AttackInfos']) for x in decoded),types=dict(collections.Counter(x['type'] for x in decoded)),errors=errors,samples=[dict(type=x['type'],direction=x['direction'],pipeline=x['pipeline'],file=x['file'],record=x['record'],decoded={k:v for k,v in x['decoded'].items() if k!='field_spans'}) for x in decoded[:3]])
    (OUT/'伤害解码统计.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2))
    print(json.dumps(summary,ensure_ascii=False,indent=2))
    if errors:sys.exit(1)
if __name__=='__main__':main()
