// Carry candidates gathered after the SDP snapshot on the authenticated
// status polls. Offsets are acknowledged only after a successful reply.
export const candidateLimit=64
export const batchSize=8

// The phone already knows the Mac's LAN address from the invitation. For a
// .local UDP host candidate, also try that address on the advertised port.
// Retain the original candidate: the socket may belong to another interface.
export function lanAlternative(item,hostname){
 if(!hostname||!/^\d+\.\d+\.\d+\.\d+$/.test(hostname)||
    !/^(100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(hostname))return
 const fields=item.candidate.split(' ')
 if(fields[2]?.toLowerCase()!=='udp'||fields[6]!=='typ'||fields[7]!=='host'||!fields[4]?.endsWith('.local'))return
 fields[4]=hostname
 return {...item,candidate:fields.join(' ')}
}

export function iceExchange(pc,metrics,macAddress){
 const local=[]
 let sent=0,received=0,snapshot='',checkedAnswer=false
 const alternatives=new Set()
 async function tryLAN(item){
  const alternative=lanAlternative(item,macAddress)
  if(!alternative||alternatives.size>=candidateLimit)return
  const key=[alternative.sdpMLineIndex,alternative.candidate].join(':')
  if(alternatives.has(key))return
  alternatives.add(key)
  try{await pc.addIceCandidate(alternative);metrics.lanAdded=(metrics.lanAdded||0)+1}
  catch{metrics.lanRejected=(metrics.lanRejected||0)+1}
 }
 pc.onicecandidate=({candidate:c})=>{
  if(!c?.candidate||local.length>=candidateLimit)return
  metrics.localCandidates++
  if(c.address?.endsWith('.local'))metrics.mdns=(metrics.mdns||0)+1
  if(!snapshot.includes('a='+c.candidate+'\r\n')){
   const {candidate,sdpMid,sdpMLineIndex}=c
   local.push({candidate,sdpMid,sdpMLineIndex})
  }
 }
 return {
  setAddress(address){macAddress=address},
  async describe(description){
   await pc.setLocalDescription(description)
   snapshot=pc.localDescription.sdp
   // Some engines dispatch candidate events before setLocalDescription resolves.
   for(let i=local.length-1;i>=0;i--)if(snapshot.includes('a='+local[i].candidate+'\r\n'))local.splice(i,1)
   return snapshot
  },
  request(){
   return {offset:sent,items:snapshot?local.slice(sent,sent+batchSize):[],received}
  },
  async accept(reply){
   if(!reply)return
   sent=reply.ack
   if(!pc.remoteDescription)return
   // Candidates already carried by the initial answer won't be trickled.
   // Keep the browser's SDP intact and preserve its media section index.
   if(macAddress&&!checkedAnswer){
    checkedAnswer=true
    let index=-1
    for(const line of pc.remoteDescription.sdp.split(/\r?\n/)){
     if(line.startsWith('m='))index++
     if(index>=0&&line.startsWith('a=candidate:')){
      await tryLAN({candidate:line.slice(2),sdpMLineIndex:index})
     }
    }
   }
   for(const item of reply.items){
    if(pc.signalingState==='closed')return
    if(macAddress)await tryLAN(item)
    try{await pc.addIceCandidate(item);metrics.added++}
    catch{metrics.rejected++}
    received++
   }
  }
 }
}

export function sampleVideo(stats,host){
 const result={pairs:0,pairsFailed:0,pairsChecking:0,pairsSucceeded:0}
 for(const s of stats.values()){
  if(s.type==='candidate-pair'){
   result.pairs++
   if(s.state==='failed')result.pairsFailed++
   if(s.state==='in-progress')result.pairsChecking++
   if(s.state==='succeeded')result.pairsSucceeded++
  }
  if(s.type===(host?'outbound-rtp':'inbound-rtp')&&(s.kind||s.mediaType)==='video'){
   for(const key of host?['framesEncoded','framesSent','bytesSent']:['framesReceived','framesDecoded','bytesReceived']){
    if(Number.isFinite(s[key]))result[key]=(result[key]||0)+s[key]
   }
  }
  if((s.kind||s.mediaType)==='audio'){
   if(s.type==='outbound-rtp'&&Number.isFinite(s.packetsSent))result.audioPacketsSent=s.packetsSent
   if(s.type==='inbound-rtp'&&Number.isFinite(s.packetsReceived))result.audioPacketsReceived=s.packetsReceived
   if(s.type==='media-source'&&Number.isFinite(s.audioLevel))result.inputLevel=Math.round(s.audioLevel*100)
  }
  if(s.type==='transport'&&s.selectedCandidatePairId){
   const pair=stats.get(s.selectedCandidatePairId)
   if(!pair)continue
   const local=stats.get(pair.localCandidateId),remote=stats.get(pair.remoteCandidateId)
   Object.assign(result,{pair:pair.state,local:local?.candidateType,remote:remote?.candidateType,protocol:local?.protocol})
  }
 }
 return result
}

export const reasons={
 display:'主屏采集中断，请确认 Mac 已解锁并检查录屏授权',permission:'主屏尚未授权，请在 Mac 可信手机中检查录屏授权',revoked:'设备授权失效',hangup:'手动挂断',pagehide:'页面离开或刷新',track:'媒体采集结束',
 failed:'媒体连接失败',closed:'媒体连接已关闭',disconnected:'断线后未恢复',
 timeout:'媒体连接超时',signal:'信令请求中断',answer:'无法应用接听信息',
 setup:'接通准备失败',audio:'音频输出不可用',unknown:'通话结束',preview:'备用画面传输中断',
 hostTimeout:'Mac 心跳超时',phoneTimeout:'手机心跳超时',unanswered:'等待接听超时'
}
