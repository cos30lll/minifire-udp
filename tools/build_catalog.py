#!/usr/bin/env python3
"""将已恢复配置裁剪为冷启动所需静态TSV，不执行Lua，不用真实伤害作模板。"""
from pathlib import Path
import json,argparse
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--config-dir',type=Path,required=True)
p.add_argument('--output',type=Path,required=True)
a=p.parse_args()
CONFIG=a.config_dir
OUTPUT=a.output
OUTPUT.mkdir(parents=True,exist_ok=True)
guns={int(r['WeaponID']):r for r in json.loads((CONFIG/'GunWeapon.records.json').read_text(encoding='utf-8'))}
levels=json.loads((CONFIG/'GunLevel.records.json').read_text(encoding='utf-8'))
def arr(r):return ','.join(str(x) for x in r.get('array',[]) if x is not None)
rows=['# item\tlevel\tbodyRate\tbaseDamage\tdistanceThresholds\tdecDamage\tprojectileId\tbulletCount\tsource']
for lv in levels:
    gun=guns.get(int(lv['WeaponID']))
    if gun is None:continue
    rows.append('\t'.join(map(str,[gun['WeaponID'],lv['Levels'],gun['BodyDamageRate'],lv['Damage'],arr(gun['WeaponPos']),arr(lv['DecDamage']),gun['ProjectileId'],gun['ShotBulletCount'],'fixed-apk'])))
out=OUTPUT/'gun-catalog.tsv'
out.write_text('\n'.join(rows)+'\n',encoding='utf-8',newline='\n')
print('catalog_rows',len(rows)-1)

# 配件准入只从固定APK配置生成，不能依据伤害模板或把非零配件一律置为倍率1。
# 原生RefreshPartProperty的type=102分支读取Scopes；HandleProperty对两个空数组不产生数值修改。
custom=json.loads((CONFIG/'GunCustomiazations.records.json').read_text(encoding='utf-8'))
scopes={int(r['CustomizationID']):r for r in json.loads((CONFIG/'Scopes.records.json').read_text(encoding='utf-8'))}
empty={'array':[],'hash':[]}
parts=['# uniqueId\tconfigId\ttype\tslot\tneutralVerified\tname\tsource']
seen=set();allowed=[]
for r in custom:
    uid=int(r['CustomizationUniqueID']);item=int(r['CustomizationID']);kind=int(r['CustomizationType']);slot=int(r['SlotIndex'])
    if uid in seen or not 1<=uid<=255:raise ValueError('配件唯一号重复或越界')
    seen.add(uid);scope=scopes.get(item)
    # 最小修复当前全息镜，同时包含同一分支且两组属性数组也为空的普通红点。
    # 不扩大到激光枪、Royale或其他非空属性瞄具，即使其名称相同。
    neutral=(uid,item) in {(8,20102001),(9,20102002)} and kind==102 and slot==1 and r['SpecialAbility']==0 and r['AbilityParameters']==empty and scope is not None and scope['AttachmentAttributeID']==empty and scope['AttachmentAttritubeParameter']==empty
    if neutral:allowed.append(uid)
    name=str(r['Name']).replace('\t',' ').replace('\n',' ').replace('\r',' ')
    parts.append('\t'.join(map(str,[uid,item,kind,slot,int(neutral),name,'fixed-apk'])))
if sorted(allowed)!=[8,9]:raise ValueError('本次已验证瞄具配置变化，拒绝构建')
(OUTPUT/'weapon-parts.tsv').write_text('\n'.join(parts)+'\n',encoding='utf-8',newline='\n')
print('parts_rows',len(custom),'neutral_verified',allowed)
