#!/usr/bin/env python3
"""关联已有抓包中的射击、客户端伤害上报及服务器伤害广播；只读，不合成/发送消息。"""
from pathlib import Path
import bisect,collections,csv,json,math
ROOT=Path(__file__).resolve().parents[2]
CAP=ROOT/'抓包/20261130-173426/分析'
OUT=ROOT/'协议分析/纯网络命中分析'
def main():
    damage_rows=[json.loads(l) for l in (OUT/'伤害消息_只读解码.jsonl').open()]
    bullet_rows=[json.loads(l) for l in (CAP/'子弹与伤害消息.jsonl').open()]
    shots=[x for x in bullet_rows if x['type']=='NetPlayerWeaponShootMsg' and x['direction']=='c2s']
    outgoing=[(x,a) for x in damage_rows if x['direction']=='c2s' for a in x['decoded']['AttackInfos']]
    inbound=[(x,a) for x in damage_rows if x['direction']=='s2c' for a in x['decoded']['AttackInfos']]
    by_shot=collections.defaultdict(list)
    for x,a in outgoing:by_shot[(a.get('VerifiInfo',{}).get('ItemUniqueId'),a.get('UniqueInfo',{}).get('ShootIndex'))].append((x,a))
    correlations=[]
    with (OUT/'射击与伤害关联.csv').open('w',newline='') as f:
        w=csv.writer(f);w.writerow(['shot_time','unique_id','shoot_index','damage_entries','victim_ids','damage_values','shoot_file','shoot_record'])
        for shot in shots:
            d=shot['decoded'];group=by_shot.get((d['unique_id'],d['shoot_index']),[])
            row=dict(time=shot['time'],unique_id=d['unique_id'],shoot_index=d['shoot_index'],damage_entries=len(group),victims=[a['VictimNetPlayerId'] for _,a in group],damage_values=[a['DamageVal'] for _,a in group])
            correlations.append(row);w.writerow([row['time'],row['unique_id'],row['shoot_index'],len(group),'|'.join(map(str,row['victims'])),'|'.join(map(str,row['damage_values'])),shot['file'],shot['record']])
    direction_errors=[];data2=[]
    for x,a in outgoing:
        info=a.get('WeaponInfo',{});direction=a.get('GunVerifiInfo',{}).get('FireDirection')
        if direction is not None and 'HitPos' in info:
            delta=[p-q for p,q in zip(info['HitPos'],a['FirePos'])]
            distance=math.sqrt(sum(v*v for v in delta));norm=math.sqrt(sum(v*v for v in direction))
            if distance and norm:
                cosine=sum(p*q for p,q in zip(delta,direction))/(distance*norm)
                direction_errors.append(math.degrees(math.acos(max(-1,min(1,cosine)))))
        blob=a.get('VerifiInfo',{}).get('Data2')
        if blob is not None:
            raw=bytes.fromhex(blob)
            data2.append(dict(length=len(raw),ascii_hex=all(c in b'0123456789ABCDEFabcdef' for c in raw),value=blob))
    # 按未修改原始射击/目标/武器/命中位置等可见公共字段匹配，不把时间最近当成一一对应证明。
    def fingerprint(a):
        return (a['AttackerNetPlayerId'],a['VictimNetPlayerId'],a['ItemId'],a['DamageType'],a['HitPart'],a['DamageVal'],tuple(a['FirePos']),tuple(a.get('WeaponInfo',{}).get('HitPos',[])))
    matches=[]
    for x,a in inbound:
        candidates=[(source,b) for source,b in outgoing if fingerprint(a)==fingerprint(b) and source['time']<=x['time']]
        matches.append(dict(server_file=x['file'],server_record=x['record'],victim=a['VictimNetPlayerId'],candidate_count=len(candidates),candidate_shoot_indices=[b.get('UniqueInfo',{}).get('ShootIndex') for _,b in candidates],ResInfo=a.get('ResInfo')))
    summary=dict(scope='only already captured unmodified traffic; no acceptance evidence for edited messages',shots=len(shots),outgoing_messages=sum(x['direction']=='c2s' for x in damage_rows),outgoing_damage_entries=len(outgoing),shots_with_report=sum(x['damage_entries']>0 for x in correlations),shots_without_observed_report=sum(x['damage_entries']==0 for x in correlations),multi_target_shots=[x for x in correlations if x['damage_entries']>1],server_damage_broadcasts=len(inbound),server_unique_public_field_matches=sum(x['candidate_count']==1 for x in matches),server_public_field_match_details=matches,data2_present=len(data2),data2_lengths=dict(collections.Counter(x['length'] for x in data2)),data2_ascii_hex=sum(x['ascii_hex'] for x in data2),data2_unique=len({x['value'] for x in data2}),fire_to_hit_direction_angle_degrees=dict(count=len(direction_errors),maximum=max(direction_errors) if direction_errors else None,median=sorted(direction_errors)[len(direction_errors)//2] if direction_errors else None),warning='Without a report, changing trajectory alone cannot change this recorded report path; server-side behavior and alternative messages not established.')
    (OUT/'射击命中关联统计.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2))
    print(json.dumps({k:v for k,v in summary.items() if k!='server_public_field_match_details'},ensure_ascii=False,indent=2))
if __name__=='__main__':main()