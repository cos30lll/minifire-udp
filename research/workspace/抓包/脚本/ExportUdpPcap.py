#!/usr/bin/env python3
"""导出按原始时间排序、去除轮换重复记录的战斗 UDP PCAP；原件不变。"""
from pathlib import Path
import struct,hashlib,json,sys
BASE=Path(sys.argv[1]);OUT=BASE/'分析'
rows=[json.loads(s) for s in (OUT/'udp.jsonl').open()]
# 以解析阶段确认的原始分段名/record编号回取原始链路帧，避免重新合成 IP/UDP。
wanted={(x['file'],x['record']) for x in rows};records=[]
for path in sorted(BASE.glob('part-*.pcap')):
    b=path.read_bytes();pos=24;n=0
    while pos+16<=len(b):
        header=b[pos:pos+16];sec,usec,cap,wire=struct.unpack('<IIII',header);pos+=16;frame=b[pos:pos+cap];pos+=cap;n+=1
        if (path.name,n) in wanted:records.append((sec,usec,header,frame))
records.sort(key=lambda r:(r[0],r[1]))
target=OUT/'战斗UDP_去重.pcap'
with target.open('wb') as f:
    f.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,262144,276))
    for sec,usec,header,frame in records:f.write(header);f.write(frame)
manifest=dict(note='PCAP 原始帧未修改，仅按时间合并并排除轮换重复记录。抓包可能含会话标识，勿公开分享。',source=[dict(file=p.name,bytes=p.stat().st_size,sha256=hashlib.sha256(p.read_bytes()).hexdigest()) for p in sorted(BASE.glob('part-*.pcap'))],udp_pcap=dict(file=target.name,records=len(records),bytes=target.stat().st_size,sha256=hashlib.sha256(target.read_bytes()).hexdigest()))
(OUT/'抓包清单.json').write_text(json.dumps(manifest,ensure_ascii=False,indent=2));print(json.dumps(manifest['udp_pcap'],ensure_ascii=False))