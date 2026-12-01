#!/usr/bin/env python3
"""本次已观察到的三种 UTP pipeline 离线拆包。
1=分片，2=顺序号+分片，3=可靠流；可靠流按双向序号去重、排序后读取四字节长度。
仅接受完整 batch，坐标必须处在 NamedMessage 业务边界，绝不盲扫 float。
未覆盖其他版本/全部 pipeline；所有失败保留到 JSON，不强行恢复。
"""
from pathlib import Path
import sys,json,struct,collections,re,csv,datetime
BASE=Path(sys.argv[1]); OUT=BASE/'分析'; ROOT=BASE.parent.parent
sys.path.insert(0,str(ROOT/'协议分析/脚本'))
import ProtocolOffline as P
original_rows=sorted([json.loads(l) for l in (OUT/'udp.jsonl').open()],key=lambda x:x['time'])
counts=collections.Counter(); errors=[]; messages=[]; streams=collections.defaultdict(dict); fragvals=collections.Counter()
# 某些系统抓包记录包含两个完整 UTP 包（可能与设备收包聚合有关）。
# 只在第二个相同方向 token 头两侧均能完整解析长度队列/batch 时拆分，避免把业务数据误切。
def complete_utp_chunk(b):
    try:
        if len(b)<13 or b[:2]!=b'\x04\x02':return False
        pipe=b[10]
        if pipe==3:
            if len(b)<23 or struct.unpack_from('<H',b,11)[0]!=0:return False
            pos=23
        elif pipe in (1,2):
            head=11 if pipe==1 else 13
            if struct.unpack_from('<H',b,head)[0]&0xc000!=0xc000:return False
            pos=head+2
        else:return False
        batches=0
        while pos+4<=len(b):
            size=struct.unpack_from('<I',b,pos)[0];pos+=4
            if size<2 or pos+size>len(b):return False
            batch=P.decode_batch(b[pos:pos+size])
            if batch['bytes_consumed']!=size:return False
            pos+=size;batches+=1
        return pos==len(b) and batches>0
    except (ValueError,struct.error):return False
rows=[]
for x in original_rows:
    b=bytes.fromhex(x['hex']);off=b.find(b[:10],10) if len(b)>10 and b[:2]==b'\x04\x02' else -1
    if off>0 and complete_utp_chunk(b[:off]) and complete_utp_chunk(b[off:]):
        counts['validated_coalesced_records']+=1
        for pos,chunk in ((0,b[:off]),(off,b[off:])):
            item=dict(x);item.update(hex=chunk.hex(),length=len(chunk),coalesced_offset=pos);rows.append(item)
    else:rows.append(x)
counts['udp_records']=len(original_rows)
# 声明中 namespace + 顶层类型名为对应 FullName；未发现声明时保留原始 hash。
names=collections.defaultdict(list);ns=''
for line in (ROOT/'SDK/按程序集/Assembly-CSharp.cs').read_text().splitlines():
    if line.startswith('// Namespace:'):ns=line.split(':',1)[1].strip()
    m=re.match(r'(?:public|internal|private)\s+(?:(?:sealed|abstract|static|readonly)\s+)*(?:class|struct|enum)\s+([\w`]+)',line)
    if m:
        name=(ns+'.' if ns else '')+m[1];names[P.string_hash(name)].append(name)

def fail(kind,x,detail):errors.append(dict(kind=kind,file=x.get('file'),record=x.get('record'),detail=str(detail)))
def parse_batch(raw,x,pipeline,stream_offset=None):
    try:
        batch=P.decode_batch(raw)
        if batch['bytes_consumed']!=len(raw):raise ValueError('batch trailing bytes')
    except Exception as e:fail('batch',x,e);return
    counts['batches']+=1
    for m in batch['messages']:
        payload=bytes.fromhex(m['payload_hex']);entry=dict(time=x['time'],file=x['file'],record=x['record'],direction='c2s' if x['src'].startswith('10.') else 's2c',pipeline=pipeline,message_type=m['message_type'],message_index=m['index'],size=m['size'],payload_hex=payload.hex(),stream_offset=stream_offset)
        if m['message_type']==7 and payload:
            ident=payload[0];entry['named_id']=ident
            if ident in (1,2,4):
                off=2 if entry['direction']=='c2s' and ident==1 else 1
                if len(payload)<off+6:fail('broadcast_short',x,len(payload))
                else:
                    player,hashvalue=struct.unpack_from('<HI',payload,off);body=payload[off+6:]
                    entry.update(player_id=player,type_hash=f'0x{hashvalue:08x}',type_names=names.get(hashvalue,[]),body_hex=body.hex())
                    if off==2:entry['delivery']=payload[1]
                    if hashvalue in P.HASHES:
                        try:
                            coordinate=P.decode_body(body,P.HASHES[hashvalue])
                            if coordinate['bytes_consumed']!=len(body):raise ValueError('coordinate trailing bytes')
                            entry['decoded']=coordinate
                        except Exception as e:fail('coordinate',x,e)
        messages.append(entry)

def frame_queue(buf,x,pipeline,allow_partial=False):
    pos=0; batches=0
    while pos+4<=len(buf):
        size=struct.unpack_from('<I',buf,pos)[0]
        if size>32*1024*1024 or size<2:fail('queue_length',x,(pos,size,len(buf)));break
        if pos+4+size>len(buf):
            if not allow_partial:fail('queue_incomplete',x,(pos,size,len(buf)))
            break
        parse_batch(buf[pos+4:pos+4+size],x,pipeline,pos);pos+=4+size;batches+=1
    if pos<len(buf):counts['unconsumed_queue_bytes']+=len(buf)-pos
    return pos,batches

for x in rows:
    b=bytes.fromhex(x['hex']);counts['udp_packets']+=1
    if len(b)<10 or b[0]>6 or b[1]&~3:fail('unknown_udp',x,b[:12].hex());continue
    counts['utp_type_'+str(b[0])]+=1
    if b[0]!=4:continue
    if b[1]!=2:fail('unsupported_flags',x,b[1]);continue
    pipe=b[10];counts['pipeline_'+str(pipe)]+=1
    if pipe==3:
        typ,processing,seq,ack,mask=struct.unpack_from('<HHHHI',b,11)
        if typ==1:counts['reliable_ack_only']+=1;continue
        if typ!=0:fail('reliable_type',x,typ);continue
        key=(x['src'],x['sp'],x['dst'],x['dp'],b[2:10].hex())
        data=b[23:]
        if seq in streams[key]:
            counts['reliable_retransmits']+=1
            if streams[key][seq][0]!=data:fail('reliable_sequence_conflict',x,seq)
        else:streams[key][seq]=(data,x)
    elif pipe in (1,2):
        offset=11 if pipe==1 else 13
        header=struct.unpack_from('<H',b,offset)[0];fragvals[(pipe,f'{header&0xc000:04x}')]+=1
        if header&0xc000!=0xc000:fail('fragmented_unreliable_not_implemented',x,header);continue
        frame_queue(b[offset+2:],x,pipe)
    else:fail('unknown_pipeline',x,pipe)

streamstats=[]
for key,parts in streams.items():
    seqs=sorted(parts);gaps=[s for s in range(seqs[0],seqs[-1]+1) if s not in parts]
    if gaps:
        fail('reliable_gaps',parts[seqs[0]][1],gaps);continue
    data=b''.join(parts[s][0] for s in seqs);pointer=0;boundaries=[]
    for s in seqs:
        boundaries.append((pointer,pointer+len(parts[s][0]),parts[s][1],s));pointer+=len(parts[s][0])
    pos=0;num=0;index=0
    while pos+4<=len(data):
        size=struct.unpack_from('<I',data,pos)[0]
        if size<2 or size>32*1024*1024 or pos+4+size>len(data):break
        while index+1<len(boundaries) and boundaries[index][1]<=pos:index+=1
        x=boundaries[index][2];parse_batch(data[pos+4:pos+4+size],x,3,pos);pos+=4+size;num+=1
    if pos!=len(data):fail('reliable_stream_tail',boundaries[-1][2],dict(consumed=pos,total=len(data),tail=data[pos:pos+32].hex()))
    streamstats.append(dict(src=key[0],sp=key[1],dst=key[2],dp=key[3],min_seq=seqs[0],max_seq=seqs[-1],segments=len(parts),gaps=gaps,bytes=len(data),consumed=pos,batches=num))
messages.sort(key=lambda x:(x['time'],x['message_index']))
with (OUT/'业务消息.jsonl').open('w') as f:
    for x in messages:f.write(json.dumps(x,ensure_ascii=False)+'\n')
coords=[x for x in messages if x.get('decoded') and x['decoded']['kind'] in ('transform','real')]
with (OUT/'玩家坐标.csv').open('w',newline='') as f:
    writer=csv.writer(f);writer.writerow(['time_beijing','unix_time','direction','player_id','type','x','y','z','rotation_y_degrees','file','record'])
    for x in coords:
        d=x['decoded'];po=d['position'];ts=datetime.datetime.fromtimestamp(x['time'],datetime.timezone(datetime.timedelta(hours=8))).isoformat(timespec='milliseconds')
        writer.writerow([ts,x['time'],x['direction'],x['player_id'],d['kind'],po['x'],po['y'],po['z'],d['rotation_y_degrees'],x['file'],x['record']])
summary=collections.Counter((x.get('direction'),x.get('type_hash'),','.join(x.get('type_names',[]))) for x in messages if 'type_hash' in x)
summary=[dict(direction=k[0],hash=k[1],names=k[2],count=v) for k,v in summary.most_common()]
players=[]
for pid in sorted(set(x['player_id'] for x in coords)):
    group=[x for x in coords if x['player_id']==pid];axes={a:[x['decoded']['position'][a] for x in group] for a in 'xyz'}
    players.append(dict(player_id=pid,count=len(group),directions=dict(collections.Counter(x['direction'] for x in group)),range={a:[min(v),max(v)] for a,v in axes.items()}))
result=dict(counts=dict(counts),fragments=[dict(pipeline=k[0],flags=k[1],count=v) for k,v in fragvals.items()],reliable_streams=streamstats,errors=errors,message_count=len(messages),message_types=dict(collections.Counter(x['message_type'] for x in messages)),typed_messages=summary,coordinate_count=len(coords),players=players,coordinate_samples=coords[:4])
(OUT/'拆包统计.json').write_text(json.dumps(result,ensure_ascii=False,indent=2))
print(json.dumps(result,ensure_ascii=False,indent=2))