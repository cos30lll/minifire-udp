#!/usr/bin/env python3
"""离线读取本次经典 PCAP；合并时间戳相同的轮换重复包，拆分 TCP/UDP。
不附加游戏、不连接服务器；IP 分片只统计，未重组数据不会当完整业务包。
"""
from pathlib import Path
import struct, socket, json, hashlib, collections, datetime, sys
BASE=Path(sys.argv[1])
OUT=BASE/'分析'; OUT.mkdir(exist_ok=True)
flows={}; seen=set(); counts=collections.Counter(); records=[]; times=[]; files=[]
hashes={bytes.fromhex('5bf7d521'):'transform',bytes.fromhex('0d332f7d'):'real',bytes.fromhex('a876671c'):'rotation'}
hits=[]
def network(frame,link):
    if link==276:
        et=struct.unpack_from('>H',frame)[0]; data=frame[20:]; iface=struct.unpack_from('>I',frame,4)[0]
    elif link==113: et=struct.unpack_from('>H',frame,14)[0]; data=frame[16:]; iface=0
    elif link==1: et=struct.unpack_from('>H',frame,12)[0]; data=frame[14:]; iface=0
    elif link in (101,228,229): et=0x800 if frame[0]>>4==4 else 0x86dd; data=frame; iface=0
    else: counts['unsupported_link']+=1; return
    if et==0x800:
        if len(data)<20:return
        hlen=(data[0]&15)*4; size=struct.unpack_from('>H',data,2)[0]; frag=struct.unpack_from('>H',data,6)[0]
        if frag&0x3fff: counts['ipv4_fragment']+=1; return
        src=socket.inet_ntop(socket.AF_INET,data[12:16]); dst=socket.inet_ntop(socket.AF_INET,data[16:20]); proto=data[9]; payload=data[hlen:size]
    elif et==0x86dd:
        if len(data)<40:return
        src=socket.inet_ntop(socket.AF_INET6,data[8:24]);dst=socket.inet_ntop(socket.AF_INET6,data[24:40]);proto=data[6];pos=40;end=40+struct.unpack_from('>H',data,4)[0]
        while proto in (0,43,44,60,51):
            if pos+2>len(data):return
            nxt=data[pos]
            if proto==44:counts['ipv6_fragment']+=1;return
            length=(data[pos+1]+2)*4 if proto==51 else (data[pos+1]+1)*8
            pos+=length;proto=nxt
        payload=data[pos:end]
    else: counts['non_ip']+=1;return
    return src,dst,proto,payload,iface
udpfile=(OUT/'udp.jsonl').open('w')
tcpfile=(OUT/'tcp.jsonl').open('w')
for path in sorted(BASE.glob('part-*.pcap')):
    raw=path.read_bytes();endian='<' if raw[:4] in (b'\xd4\xc3\xb2\xa1',b'\x4d\x3c\xb2\xa1') else '>';nano=raw[:4] in (b'\x4d\x3c\xb2\xa1',b'\xa1\xb2\x3c\x4d');link=struct.unpack_from(endian+'I',raw,20)[0];pos=24;n=0
    while pos+16<=len(raw):
        sec,frac,cap,wire=struct.unpack_from(endian+'IIII',raw,pos);pos+=16
        if pos+cap>len(raw): counts['truncated_record']+=1; break
        frame=raw[pos:pos+cap];pos+=cap;n+=1;counts['raw_packets']+=1
        if cap<wire:counts['snap_truncated']+=1
        timestamp=sec+frac/(1e9 if nano else 1e6)
        key=(sec,frac,hashlib.blake2s(frame,digest_size=16).digest())
        if key in seen:counts['rotation_duplicates']+=1;continue
        seen.add(key);counts['unique_packets']+=1;times.append(timestamp)
        net=network(frame,link)
        if not net:continue
        src,dst,proto,payload,iface=net
        if proto not in (6,17):counts['other_ip']+=1;continue
        if len(payload)<(20 if proto==6 else 8):counts['short_transport']+=1;continue
        sp,dp=struct.unpack_from('>HH',payload);protocol='udp' if proto==17 else 'tcp';counts[protocol+'_packets']+=1
        if proto==17:
            length=struct.unpack_from('>H',payload,4)[0];body=payload[8:length];seq=ack=flags=None
        else:
            seq,ack=struct.unpack_from('>II',payload,4);flags=payload[13];body=payload[(payload[12]>>4)*4:]
        ends=sorted([(src,sp),(dst,dp)]);fid=protocol+'|'+ '|'.join(f'{a}:{p}' for a,p in ends)
        if fid not in flows:flows[fid]=dict(id=len(flows)+1,protocol=protocol,endpoints=ends,packets=0,payload_bytes=0,first=timestamp,last=timestamp,directions=collections.Counter(),lengths=collections.Counter(),prefixes=collections.Counter(),samples=[])
        f=flows[fid];f['packets']+=1;f['payload_bytes']+=len(body);f['last']=max(f['last'],timestamp);f['first']=min(f['first'],timestamp);f['directions'][f'{src}:{sp}>{dst}:{dp}']+=1;f['lengths'][len(body)]+=1;f['prefixes'][body[:2].hex()]+=1
        if body and len(f['samples'])<6:f['samples'].append(dict(time=timestamp,src=src,sp=sp,dst=dst,dp=dp,length=len(body),hex=body[:192].hex()))
        r=dict(time=timestamp,file=path.name,record=n,flow=f['id'],iface=iface,src=src,sp=sp,dst=dst,dp=dp,length=len(body),hex=body.hex())
        if proto==17:
            udpfile.write(json.dumps(r)+'\n')
            for needle,kind in hashes.items():
                start=0
                while (off:=body.find(needle,start))>=0:
                    hits.append(dict(flow=f['id'],time=timestamp,kind=kind,offset=off,length=len(body),context=body[max(0,off-8):off+25].hex(),file=path.name,record=n));start=off+4
        elif body:
            r.update(seq=seq,ack=ack,flags=flags);tcpfile.write(json.dumps(r)+'\n')
    files.append(dict(name=path.name,bytes=len(raw),packets=n,trailing=len(raw)-pos))
udpfile.close();tcpfile.close()
fl=[]
for key,f in flows.items():
    f['endpoints']=[list(e) for e in f['endpoints']];f['directions']=dict(f['directions']);f['lengths']=dict(f['lengths'].most_common(20));f['prefixes']=dict(f['prefixes'].most_common(20));fl.append(f)
fl.sort(key=lambda f:f['payload_bytes'],reverse=True)
result=dict(counts=dict(counts),files=files,first=min(times),last=max(times),duration=max(times)-min(times),flows=fl,coordinate_hash_hits=hits)
(OUT/'流量统计.json').write_text(json.dumps(result,ensure_ascii=False,indent=2))
print(json.dumps(dict(counts=dict(counts),duration=result['duration'],hash_hits=len(hits),out=str(OUT)),ensure_ascii=False,indent=2))
for f in fl[:35]:print(f['id'],f['protocol'],f['endpoints'],'packets',f['packets'],'bytes',f['payload_bytes'],'prefix',list(f['prefixes'].items())[:6])
print('UDP FLOWS')
for f in fl:
    if f['protocol']=='udp':print(json.dumps(f,ensure_ascii=False))
print('HASH HITS',json.dumps(hits[:12],ensure_ascii=False))
