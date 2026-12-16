import {batchSize,candidateLimit,reasons} from './public/connection.js'

// Only the live call holds SDP and ICE addresses. Keep the previous report
// separate so it is safe to show after the host page reloads.
export function startReport(now){
 return {started:new Date(now).toISOString(),events:[],host:{},phone:{}}
}
export function exchange(call,side,ice){
 if(!ice)return
 const outgoing=call.candidates[side]
 const incoming=call.candidates[side==='host'?'phone':'host']
 const {offset,items,received}=ice
 if(!Number.isInteger(offset)||offset<0||offset>outgoing.length||
    !Number.isInteger(received)||received<0||received>incoming.length||
    !Array.isArray(items)||items.length>batchSize||offset+items.length>candidateLimit)throw Error('ice batch')
 const batch=items.map(({candidate,sdpMid,sdpMLineIndex})=>{
  if(typeof candidate!=='string'||!candidate.startsWith('candidate:')||candidate.length>1024||/[\r\n]/.test(candidate)||
     (sdpMid!=null&&(typeof sdpMid!=='string'||sdpMid.length>64))||
     (sdpMLineIndex!=null&&(!Number.isInteger(sdpMLineIndex)||sdpMLineIndex<0||sdpMLineIndex>65535))||
     (sdpMid==null&&sdpMLineIndex==null))throw Error('ice candidate')
  return {candidate,sdpMid,sdpMLineIndex}
 })
 outgoing.push(...batch.slice(outgoing.length-offset))
 return {ack:outgoing.length,items:incoming.slice(received,received+batchSize)}
}

const states=new Set(['muted','speaking','new','checking','connecting','connected','completed','disconnected','failed','closed','gathering','complete','stable','have-local-offer','have-remote-offer','succeeded','in-progress','waiting','frozen','host','srflx','prflx','relay','udp','tcp','attached','blocked','playing','frame','waiting-frame','captured','unavailable'])
const counts=['audioPacketsSent','audioPacketsReceived','inputLevel','localCandidates','added','rejected','mdns','lanAdded','lanRejected','framesEncoded','framesSent','bytesSent','framesReceived','framesDecoded','bytesReceived','width','height','iceErrors','statsErrors','pairs','pairsFailed','pairsChecking','pairsSucceeded','previewSent','previewDisplayed']
export function event(report,side,detail){
 report.events.push({ms:Date.now()-Date.parse(report.started),side,detail})
 if(report.events.length>60)report.events.shift()
}
// Never copy arbitrary client strings, addresses, session credentials or SDP into reports.
export function observe(report,side,metrics){
 if(!metrics)return
 const current=report[side]
 for(const key of ['talk','playback','connection','ice','gathering','signaling','video','pair','local','remote','protocol']){
  const value=metrics[key]
  if(states.has(value)&&current[key]!==value){
   current[key]=value
   event(report,side,key+'='+value)
  }
 }
 for(const key of counts){
  const value=metrics[key]
  if(Number.isSafeInteger(value)&&value>=0)current[key]=value
 }
}
export function finish(report,side,reason){
 const valid=typeof reason==='string'&&Object.hasOwn(reasons,reason)&&
  (side==='server'||!['hostTimeout','phoneTimeout','unanswered'].includes(reason))
 report.ended={side,reason:valid?reason:'unknown'}
 event(report,side,report.ended.reason)
}
export function expiry(call,now){
 if(now-call.host>20000)return 'hostTimeout'
 if(now-call.phone>20000)return 'phoneTimeout'
 if(!call.answer&&now-call.created>90000)return 'unanswered'
}

// A switch is scoped to one manually answered, video-only call. Never expose
// a frame buffer in status/diagnostics or reuse it across calls.
export function previewStatus(call,side,requested){
 if(!call.answer||call.auto||call.direct||call.routed||!call.allowPreview)return false
 if(!call.preview&&requested===true){
  call.preview={seq:0}
  event(call.report,side,'https-preview')
 }
 return !!call.preview
}
