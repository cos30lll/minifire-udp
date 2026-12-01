#!/usr/bin/env python3
"""迷你枪战离线协议辅助器。
只读取用户提供的文件/十六进制；不抓包、不连接服务器、不附加游戏。
只对显式指定且已经正确拆层的数据解码，不盲扫密文中的 float。
"""
from pathlib import Path
import argparse,struct,json,hashlib,hmac,subprocess,math

BLEND=bytes.fromhex('5c3e9da1418cca1737ecf702fa9c4fad0f9e9d37ecf9bd57ba7e343c25ccccfc')
NOISE=bytes.fromhex('dfa8f0290be37d50e8cfb49561a633a64a7524873c451878389a7993519d954c')
FULL_NAMES={
    'transform':'WildWest.NetControllers.NetPlayerTransform',
    'real':'WildWest.NetControllers.NetPlayerRealTransform',
    'rotation':'WildWest.NetControllers.NetSyncPlayerRotation',
}

def string_hash(s):
    """该构建 System.String.GetHashCode：两个交错 DJB2 累加器。"""
    values=struct.unpack('<'+'H'*(len(s.encode('utf-16le'))//2),s.encode('utf-16le'))
    a=b=5381
    for i,c in enumerate(values):
        if not c:break
        if i&1:b=((b*33)^c)&0xffffffff
        else:a=((a*33)^c)&0xffffffff
    return (a+b*1566083941)&0xffffffff

HASHES={string_hash(name):kind for kind,name in FULL_NAMES.items()}

def root_key():
    """按 BuildRoot/WriteShift 的反汇编离线重建静态根，不是会话密钥。"""
    a=bytes(x^((i*91+45)&255) for i,x in enumerate(BLEND))
    b=bytes(x^255 for x in NOISE[::-1])
    state=623493930
    context=bytearray()
    for _ in range(8):
        state^=(state<<13)&0xffffffff
        state^=state>>17
        state^=(state<<5)&0xffffffff
        state&=0xffffffff
        context.extend(struct.pack('<I',state))
    context.extend((a[i]+((b[i]<<5)|(b[i]>>3)))&255 for i in range(32))
    return hashlib.sha256(context).digest()

def derive(key,label,context=b''):
    return hmac.new(key,label.encode('ascii')+context,hashlib.sha256).digest()

def directional_keys(master,login=False):
    labels=('MFN/L/C2S','MFN/L/S2C') if login else ('MFN/C2S','MFN/S2C')
    return {direction:{'aes128':derive(master,label+'/E')[:16],
                       'hmac_sha256':derive(master,label+'/M')}
            for direction,label in zip(('c2s','s2c'),labels)}

def session_keys(nonce,salt,key_id):
    if len(nonce)!=16 or len(salt)!=32:raise ValueError('nonce 必须16字节，salt 必须32字节')
    master=derive(root_key(),'MFN/S',nonce+salt+struct.pack('<Q',key_id))
    return master,directional_keys(master)

def open_frame(frame,enc_key,mac_key):
    """HTTP/TCP NetDirCipher 帧，不是 UDP 通用解密器。"""
    if len(frame)<64 or (len(frame)-48)%16:raise ValueError('不是合法 NetDirCipher 帧长度')
    authenticated,tag=frame[:-32],frame[-32:]
    if not hmac.compare_digest(hmac.new(mac_key,authenticated,hashlib.sha256).digest(),tag):
        raise ValueError('HMAC 不匹配：拒绝解密，不输出伪明文')
    iv,ciphertext=authenticated[:16],authenticated[16:]
    result=subprocess.run(['openssl','enc','-d','-aes-128-cbc','-K',enc_key.hex(),'-iv',iv.hex(),'-nopad'],
                          input=ciphertext,capture_output=True,check=True)
    plain=result.stdout
    padding=plain[-1]
    if not 1<=padding<=16 or plain[-padding:]!=bytes([padding])*padding:
        raise ValueError('PKCS#7 填充错误')
    return plain[:-padding]

class Reader:
    def __init__(self,data,offset=0):self.data=data;self.pos=offset
    def read(self,size):
        if size<0 or self.pos<0 or self.pos+size>len(self.data):raise ValueError('数据不足，可能未正确拆层')
        out=self.data[self.pos:self.pos+size];self.pos+=size;return out
    def unpack(self,fmt):return struct.unpack(fmt,self.read(struct.calcsize(fmt)))[0]

def decode_body(data,kind,offset=0):
    r=Reader(data,offset);out={'kind':kind}
    if kind=='transform':
        flags=r.unpack('<B')
        if flags&0xc0:raise ValueError('NetVector3 保留位非零')
        xyz=[]
        for axis in range(3):
            magnitude=r.unpack('<H') if flags&(1<<(axis+3)) else 0
            xyz.append((1 if flags&(1<<axis) else -1)*magnitude/20.0)
        rotation=r.unpack('<h')
        out.update(position=dict(zip('xyz',xyz)),rotation_y_degrees=rotation/10.0,flags=flags)
    elif kind=='real':
        flags=r.unpack('<B')
        if flags&~0x1e:raise ValueError('NetPlayerRealTransform 未使用位非零')
        vals=[r.unpack('<f') if flags&(1<<i) else 0.0 for i in range(1,5)]
        if not all(math.isfinite(x) for x in vals):raise ValueError('非有限浮点值，不作为有效坐标')
        out.update(position=dict(zip('xyz',vals[:3])),rotation_y_degrees=vals[3],flags=flags)
    elif kind=='rotation':out['rotation_y_raw']=r.unpack('<h')
    else:raise ValueError('未知坐标类型')
    out.update(bytes_consumed=r.pos-offset,next_offset=r.pos)
    return out

def decode_broadcast(data,offset=0,c2s=False):
    """S1载荷：playerId:u16 + typeHash:i32 + body。
    C1广播出站载荷在这些字段前额外带 delivery:u8；C4直接消息无该字节。
    """
    r=Reader(data,offset);out={}
    if c2s:out['delivery']=r.unpack('<B')
    out['player_id']=r.unpack('<H');type_hash=r.unpack('<I')
    out.update(type_hash=f'0x{type_hash:08x}',type_hash_signed=type_hash if type_hash<0x80000000 else type_hash-0x100000000)
    if type_hash not in HASHES:raise ValueError(f'不是已确认的坐标类型 hash：{type_hash:08x}')
    body=decode_body(data,HASHES[type_hash],r.pos);out.update(body)
    out['bytes_consumed']=body['next_offset']-offset
    return out

def decode_udp_header(data,offset=0):
    r=Reader(data,offset);typ=r.unpack('<B');flags=r.unpack('<B');token=r.read(8)
    if typ>6 or flags&~3:raise ValueError('不是已确认的普通 UTP 头；可能是 DTLS/Relay/其他 UDP')
    return dict(type=typ,type_name=['ConnectionRequest','ConnectionReject','ConnectionAccept','Disconnect','Data','Ping','Pong'][typ],
                flags=flags,session_token=token.hex(),has_pipeline=bool(flags&2),has_connect_token=bool(flags&1),
                header_size=10,remainder_hex=data[r.pos:].hex(),
                warning='剩余内容仍含可选连接令牌、pipeline/可靠重传/分片头，不能直接当坐标')

def packed(r,bits):
    """Unity ByteUnpacker：长度写在低位，不是 protobuf LEB128。"""
    first=r.read(1);count=(first[0]&((1<<bits)-1))+1
    return int.from_bytes(first+r.read(count-1),'little')>>bits

def decode_batch(data,offset=0):
    """输入须已经去掉 UTP/pipeline/UTP batched length，不直接输入 UDP 原包。"""
    r=Reader(data,offset);count=r.unpack('<H');out=[]
    for i in range(count):
        zig=packed(r,1);message_type=((zig>>1)^-(zig&1))&255
        size=packed(r,2);payload=r.read(size)
        out.append(dict(index=i,message_type=message_type,size=size,payload_hex=payload.hex()))
    return dict(batch_count=count,messages=out,bytes_consumed=r.pos-offset,next_offset=r.pos)

def hex_values(obj):
    if isinstance(obj,bytes):return obj.hex()
    if isinstance(obj,dict):return {k:hex_values(v) for k,v in obj.items()}
    return obj

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode',choices=['udp-header','batch','broadcast','transform','real','rotation','keys','open-frame'])
    parser.add_argument('--hex',dest='hex_data',help='待解析的字节十六进制，不是 hex 文本文件路径')
    parser.add_argument('--file',help='原始二进制输入文件')
    parser.add_argument('--offset',type=lambda x:int(x,0),default=0)
    parser.add_argument('--c2s',action='store_true',help='broadcast 输入来自C1时多读1字节delivery')
    parser.add_argument('--nonce');parser.add_argument('--salt');parser.add_argument('--key-id',type=lambda x:int(x,0))
    parser.add_argument('--login',action='store_true',help='keys/open-frame 使用固定登录方向密钥')
    parser.add_argument('--direction',choices=['c2s','s2c'],default='s2c')
    parser.add_argument('--output',help='仅 open-frame：保存通过 HMAC 验证的明文')
    args=parser.parse_args()
    if args.mode in ['keys','open-frame']:
        if args.login:keys=directional_keys(root_key(),login=True);master=None
        else:
            if not all(x is not None for x in (args.nonce,args.salt,args.key_id)):
                parser.error('需要实际会话 --nonce --salt --key-id，或 --login；APK不能给出当前会话值')
            master,keys=session_keys(bytes.fromhex(args.nonce),bytes.fromhex(args.salt),args.key_id)
        if args.mode=='keys':print(json.dumps(hex_values(dict(master=master,keys=keys)),indent=2));return
    data=Path(args.file).read_bytes() if args.file else bytes.fromhex(args.hex_data or '')
    if args.mode=='udp-header':out=decode_udp_header(data,args.offset)
    elif args.mode=='batch':out=decode_batch(data,args.offset)
    elif args.mode=='broadcast':out=decode_broadcast(data,args.offset,args.c2s)
    elif args.mode=='open-frame':
        key=keys[args.direction];plain=open_frame(data[args.offset:],key['aes128'],key['hmac_sha256'])
        if args.output:Path(args.output).write_bytes(plain)
        out=dict(authenticated=True,plaintext_size=len(plain),plaintext_hex=plain.hex(),output=args.output)
    else:out=decode_body(data,args.mode,args.offset)
    print(json.dumps(out,ensure_ascii=False,indent=2))

if __name__=='__main__':main()