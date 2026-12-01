#!/usr/bin/env python3
"""将已拆层的真实子弹消息导出；按 reader 证据读取，不用内存字段偏移猜线格式。"""
from pathlib import Path
import sys,json,csv,struct,collections,datetime
BASE=Path(sys.argv[1]);OUT=BASE/'分析';ROOT=BASE.parent.parent
sys.path.insert(0,str(ROOT/'协议分析/脚本'));import ProtocolOffline as P
rows=[json.loads(l) for l in (OUT/'业务消息.jsonl').open()]
selected=[];errors=[]
def vector(r):
    flags=r.unpack('<B')
    if flags&0xc0:raise ValueError('vector reserved bits')
    return {a:(1 if flags&(1<<i) else -1)*(r.unpack('<H') if flags&(1<<(i+3)) else 0)/20 for i,a in enumerate('xyz')}
for x in rows:
    names=x.get('type_names',[])
    if not names:continue
    name=names[0].rsplit('.',1)[-1]
    if name not in ('NetPlayerWeaponShootMsg','NetWeaponFireMsg','NetBulletTrajectoryMsg','NetPlayerBulletEffectReq','NetPlayerBulletEffectNotice','ClientAttackDamageMessage','ClientAttackDamageSetMessage','AttackDamageInfo'):continue
    entry={k:x[k] for k in ('time','file','record','direction','pipeline','player_id','type_hash','body_hex')};entry['type']=name
    reader=P.Reader(bytes.fromhex(x['body_hex']))
    try:
        if name=='NetBulletTrajectoryMsg':entry['decoded']=dict(muzzle_idx=reader.unpack('<B'),target_pos=vector(reader))
        elif name=='NetWeaponFireMsg':entry['decoded']=dict(mute_switch=reader.unpack('<B'),flame_switch=bool(reader.unpack('<B')),muzzle_idx=reader.unpack('<B'))
        elif name=='NetPlayerWeaponShootMsg':
            flags=reader.unpack('<B');width=(0,1,2,4)
            def ranged(code):return int.from_bytes(reader.read(width[code]),'little')
            entry['decoded']=dict(flags=flags,unique_id=ranged(flags&3),shoot_index=ranged((flags>>2)&3),is_transform=bool(reader.unpack('<B')) if flags&16 else False,bullet_count=reader.unpack('<B') if flags&32 else 1,cost_ammo=reader.unpack('<B') if flags&64 else 1)
        elif name=='NetPlayerBulletEffectReq':entry['decoded']=dict(item_id=reader.unpack('<i'),unique_id=reader.unpack('<I'),shoot_index=reader.unpack('<I'),position=vector(reader))
        elif name=='NetPlayerBulletEffectNotice':entry['decoded']=dict(net_player_id=reader.unpack('<H'),bullet_effect=reader.unpack('<i'),position=vector(reader))
        else:entry['decode_status']='identified_type_only_body_not_fully_decoded'
        if 'decoded' in entry and reader.pos!=len(reader.data):raise ValueError(f'trailing bytes: {reader.pos}/{len(reader.data)}')
    except (ValueError,struct.error) as e:errors.append(dict(file=x['file'],record=x['record'],type=name,error=str(e)));entry.pop('decoded',None);entry['decode_error']=str(e)
    selected.append(entry)
with (OUT/'子弹与伤害消息.jsonl').open('w') as f:
    for x in selected:f.write(json.dumps(x,ensure_ascii=False)+'\n')
with (OUT/'弹道目标点.csv').open('w',newline='') as f:
    w=csv.writer(f);w.writerow(['unix_time','direction','player_id','muzzle_idx','target_x','target_y','target_z','file','record'])
    for x in selected:
        if x['type']!='NetBulletTrajectoryMsg' or 'decoded' not in x:continue
        d=x['decoded'];v=d['target_pos'];w.writerow([x['time'],x['direction'],x['player_id'],d['muzzle_idx'],v['x'],v['y'],v['z'],x['file'],x['record']])
summary=dict(counts=[dict(direction=k[0],type=k[1],count=v) for k,v in collections.Counter((x['direction'],x['type']) for x in selected).most_common()],fully_decoded=sum('decoded' in x for x in selected),errors=errors,samples={n:[x for x in selected if x['type']==n][:3] for n in ('NetPlayerWeaponShootMsg','NetBulletTrajectoryMsg','NetWeaponFireMsg')})
(OUT/'子弹分析统计.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2));print(json.dumps(summary,ensure_ascii=False,indent=2))