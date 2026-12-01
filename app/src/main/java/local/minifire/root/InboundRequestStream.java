package local.minifire.root;

import java.util.Arrays;
import java.util.LinkedHashMap;

/**
 * 入站等长字段编辑：逐段立即判决，不把初始大消息扣在NFQUEUE里等整批闭合。
 * 该连接从序号0开始追踪长度边界。只可能在已经确认的9字节ACE请求最后一字节置1；
 * 其他字节不改。乱序先透传并记住原字节，之后补解析时禁止追改已放行分段。
 * 重传复用首次放行结果。无ACK伪造、无边界扫描、无延期内核包、无长度重排。
 */
final class InboundRequestStream {
    private static final class Segment {byte[] original,result;boolean parsed;}
    private final LinkedHashMap<Integer,Segment> history=new LinkedHashMap<>();
    private int next,bytes;
    private boolean started,broken;
    private int lengthBytes,lengthValue,batchLeft=-1,countBytes,countValue,messages;
    private int stage,packedBytes,packedCount,packedValue,type,payloadSize,payloadAt;
    private final byte[] named=new byte[9];
    long requests,retransmits,outOfOrder;
    String state="入站逐段等待序号0（不扣包）";
    void reset() {history.clear();next=bytes=0;started=broken=false;lengthBytes=lengthValue=countBytes=countValue=messages=stage=packedBytes=packedCount=packedValue=type=payloadSize=payloadAt=0;batchLeft=-1;requests=retransmits=outOfOrder=0;state="入站逐段等待序号0（不扣包）";}
    boolean blocked(){return broken;}
    byte[] feed(byte[] udp,ColdStartState cold,boolean enabled) {
        // 已有实包存在两个完整UTP datagram聚合；必须两侧同token头且批次完整。
        // 不是在未知分段内寻找像长度前缀的字节；分段未闭合时绝不猜切点。
        for(int at=23;at<=udp.length-13;at++) {
            boolean same=true;for(int i=0;i<10;i++)if(udp[at+i]!=udp[i]){same=false;break;}
            if(!same||!UtpCodec.completeChunk(udp,0,at)||!UtpCodec.completeChunk(udp,at,udp.length))continue;
            byte[] left=Arrays.copyOfRange(udp,0,at),right=Arrays.copyOfRange(udp,at,udp.length);
            byte[] a=left[10]==3?feedSingle(left,cold,enabled):null,b=right[10]==3?feedSingle(right,cold,enabled):null;
            if(a==null&&b==null)return null;
            byte[] result=Arrays.copyOfRange(udp,23,udp.length);
            if(a!=null)System.arraycopy(a,0,result,0,a.length);
            if(b!=null)System.arraycopy(b,0,result,at,b.length);
            return result;
        }
        return feedSingle(udp,cold,enabled);
    }
    private byte[] feedSingle(byte[] udp,ColdStartState cold,boolean enabled) {
        int seq=UtpCodec.u16(udp,15);byte[] original=Arrays.copyOfRange(udp,23,udp.length);
        Segment previous=history.get(seq);
        if(previous!=null) {
            if(!Arrays.equals(previous.original,original)) {broken=true;state="入站同序号内容冲突，停止新请求编辑";throw new IllegalStateException(state);}
            retransmits++;return Arrays.equals(previous.original,previous.result)?null:previous.result;
        }
        if(broken)return null;
        if(!started) {
            started=true;
            if(seq!=0){broken=true;state="入站首见序号="+seq+"，缺少连接开头，仅透传且不编辑请求";return null;}
        }
        int ahead=(seq-next)&65535;
        if(ahead>=32768) {broken=true;state="入站旧分段超出重传缓存，仅透传停止新编辑";return null;}
        if(ahead>512) {broken=true;state="入站乱序窗口超限，仅透传停止新编辑";return null;}
        Segment segment=new Segment();segment.original=original;segment.result=original;history.put(seq,segment);bytes+=original.length*2;
        if(seq!=next)outOfOrder++;
        // 当前段若顺序到达，可当场编辑；更早已透传的乱序段只补解析，结果不回写。
        while(true) {
            Segment s=history.get(next);if(s==null||s.parsed)break;
            boolean edit=s==segment&&enabled;
            try {s.result=consume(s.original,cold,edit);}
            catch(IllegalArgumentException e) {broken=true;state="入站长度状态不支持："+e.getMessage()+"；停止新编辑";s.result=s.original;break;}
            s.parsed=true;next=(next+1)&65535;
        }
        while(history.size()>4096||bytes>8*1024*1024) {
            Integer first=history.keySet().iterator().next();Segment s=history.get(first);
            if(!s.parsed){broken=true;state="入站解析缓存超限，停止新编辑";break;}
            history.remove(first);bytes-=s.original.length*2;
        }
        if(!broken)state="入站逐段next="+next+" 请求置1="+requests+" 乱序透传="+outOfOrder+" 重传复用="+retransmits+" NFQUEUE待判决=0";
        return Arrays.equals(segment.original,segment.result)?null:segment.result;
    }
    private byte[] consume(byte[] input,ColdStartState cold,boolean enabled) {
        byte[] out=input;
        for(int at=0;at<input.length;at++) {
            int value=input[at]&255;
            if(batchLeft<0) {
                lengthValue|=value<<(8*lengthBytes++);
                if(lengthBytes==4) {
                    if(lengthValue<2||lengthValue>1024*1024)throw new IllegalArgumentException("batch length="+lengthValue);
                    batchLeft=lengthValue;lengthBytes=lengthValue=0;countBytes=countValue=0;stage=0;
                }
                continue;
            }
            if(batchLeft<=0)throw new IllegalArgumentException("batch boundary");
            batchLeft--;
            if(countBytes<2) {
                countValue|=value<<(8*countBytes++);
                if(countBytes==2){messages=countValue;if(messages>2048)throw new IllegalArgumentException("message count");}
            } else if(stage==0||stage==1) {
                int bits=stage==0?1:2;
                if(packedBytes==0){packedCount=(value&((1<<bits)-1))+1;packedValue=0;}
                packedValue|=value<<(8*packedBytes++);
                if(packedBytes==packedCount) {
                    long unsigned=Integer.toUnsignedLong(packedValue)>>>bits;packedBytes=0;
                    if(unsigned>Integer.MAX_VALUE)throw new IllegalArgumentException("packed overflow");
                    int n=(int)unsigned;
                    if(stage==0){type=((n>>>1)^-(n&1))&255;stage=1;}
                    else {payloadSize=n;payloadAt=0;if(n>batchLeft)throw new IllegalArgumentException("payload boundary");stage=2;if(n==0)finishMessage();}
                }
            } else {
                if(type==7&&payloadSize==9) {
                    named[payloadAt]=(byte)value;
                    if(payloadAt==8&&named[0]==4&&UtpCodec.i32(named,3)==ColdStartState.ACE_REQUEST
                            &&(named[7]==0||named[7]==1)&&value==0&&enabled) {
                        if(out==input)out=input.clone();out[at]=1;requests++;cold.sdkRequests++;
                    }
                }
                payloadAt++;if(payloadAt==payloadSize)finishMessage();
            }
            if(batchLeft==0) {
                if(countBytes!=2||messages!=0||stage!=0||packedBytes!=0)throw new IllegalArgumentException("incomplete batch end");
                batchLeft=-1;
            }
        }
        return out;
    }
    private void finishMessage(){if(messages<=0)throw new IllegalArgumentException("too many messages");messages--;stage=0;}
}