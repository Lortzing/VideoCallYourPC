import test from 'node:test'
import assert from 'node:assert/strict'
import {iceExchange,sampleVideo} from '../public/connection.js'
import {exchange,expiry,finish,observe,startReport,previewStatus} from '../signaling.js'

const makeCall=()=>({candidates:{host:[],phone:[]}})
function candidate(n){
 const init={candidate:'candidate:'+n+' 1 udp 123 192.0.2.1 12345 typ host',sdpMid:'0',sdpMLineIndex:0}
 return {...init,toJSON:()=>init}
}
test('SDP snapshot cannot shift an acknowledged candidate offset',async()=>{
 const pc={setLocalDescription:()=>Promise.resolve()}
 const ice=iceExchange(pc,{localCandidates:0})
 const early=candidate(1),late=candidate(2)
 const pending=ice.describe({})
 pc.onicecandidate({candidate:early})
 assert.deepEqual(ice.request().items,[])
 pc.localDescription={sdp:'v=0\r\na='+early.candidate+'\r\n'}
 await pending
 pc.onicecandidate({candidate:late})
 assert.deepEqual(ice.request().items,[late.toJSON()])
})
test('late candidates survive a lost reply and wait for remote SDP; one bad candidate does not stall the next',async()=>{
 const call=makeCall(),metrics={added:0,rejected:0}
 const remote={addIceCandidate:async item=>{if(item.candidate===candidate(1).candidate)throw Error()}}
 const ice=iceExchange(remote,metrics)
 const request={items:[candidate(1).toJSON(),candidate(2).toJSON()],offset:0,received:0}
 exchange(call,'phone',request)
 assert.equal(exchange(call,'phone',request).ack,2)
 await ice.accept(exchange(call,'host',ice.request()))
 assert.equal(ice.request().received,0)
 remote.remoteDescription={}
 await ice.accept(exchange(call,'host',ice.request()))
 assert.deepEqual(metrics,{added:1,rejected:1})
 assert.equal(ice.request().received,2)
 assert.deepEqual(exchange(call,'host',ice.request()).items,[])
 assert.throws(()=>exchange(call,'phone',{...request,items:Array(9).fill(request.items[0])}))
 assert.throws(()=>exchange(call,'phone',{...request,items:[{candidate:'wrong'}]}))
 assert.throws(()=>exchange(call,'host',{...request,offset:1}))
 assert.equal(makeCall().candidates.phone.length,0)
})
test('video statistics exclude audio, candidate addresses and credentials; reports remain bounded',()=>{
 const stats=new Map([
  ['v',{type:'outbound-rtp',kind:'video',framesSent:8,bytesSent:100}],
  ['a',{type:'outbound-rtp',kind:'audio',bytesSent:400}],
  ['recv',{type:'inbound-rtp',mediaType:'video',framesDecoded:4}],
  ['t',{type:'transport',selectedCandidatePairId:'pair'}],
  ['pair',{type:'candidate-pair',state:'succeeded',localCandidateId:'l',remoteCandidateId:'r'}],
  ['l',{candidateType:'host',protocol:'udp',address:'private'}],
  ['r',{candidateType:'host',address:'private'}]
 ])
 const report=startReport(Date.now())
 observe(report,'host',{...sampleVideo(stats,true),sdp:'private',connection:'private',bytesReceived:-1})
 observe(report,'phone',sampleVideo(stats,false))
 assert.equal(report.host.bytesSent,100)
 assert.equal(report.host.pair,'succeeded')
 assert.equal(report.host.pairsSucceeded,1)
 assert.equal(report.phone.framesDecoded,4)
 assert.equal(report.host.bytesReceived,undefined)
 assert.equal(report.phone.bytesSent,undefined)
 for(let i=0;i<100;i++)observe(report,'host',{ice:i%2?'checking':'failed'})
 finish(report,'phone','private')
 assert.equal(report.ended.reason,'unknown')
 assert.equal(report.events.length,60)
 assert.ok(!JSON.stringify(report).includes('private'))
 finish(report,'phone',['hangup'])
 assert.equal(report.ended.reason,'unknown')
 finish(report,'phone','hostTimeout')
 assert.equal(report.ended.reason,'unknown')
})
test('distinguish heartbeat and answer timeouts',()=>{
 const call={created:0,host:95000,phone:95000}
 assert.equal(expiry(call,100000),'unanswered')
 assert.equal(expiry({...call,answer:true},100000),undefined)
 assert.equal(expiry({...call,phone:1},100000),'phoneTimeout')
 assert.equal(expiry({...call,host:1},100000),'hostTimeout')
})

test('the phone adds the known Mac LAN route for UDP mDNS only and keeps the original',async()=>{
 const items=[],metrics={added:0,rejected:0}
 const pc={remoteDescription:{sdp:'v=0\r\n'},addIceCandidate:async item=>items.push(item)}
 const mdns={...candidate(1).toJSON(),candidate:'candidate:1 1 udp 123 device.local 54321 typ host generation 0'}
 const tcp={...mdns,candidate:mdns.candidate.replace('udp','tcp')}
 const direct=candidate(2).toJSON()
 const ice=iceExchange(pc,metrics,'192.168.42.23')
 await ice.accept({ack:0,items:[mdns,tcp,direct]})
 assert.deepEqual(items,[{...mdns,candidate:mdns.candidate.replace('device.local','192.168.42.23')},mdns,tcp,direct])
 assert.equal(ice.request().received,3)
 assert.equal(metrics.lanAdded,1)
 const host=iceExchange(pc,metrics)
 await host.accept({ack:0,items:[mdns]})
 assert.equal(items.length,5)
 assert.equal(items[4],mdns)
})

test('an mDNS route included in the original answer gets one additional LAN route in the right media section',async()=>{
 const items=[]
 const candidate='candidate:2 1 UDP 45 host.local 50001 typ host'
 const sdp='v=0\r\nm=video 9 RTP/AVP 96\r\nm=audio 9 RTP/AVP 0\r\na='+candidate+'\r\n'
 const pc={remoteDescription:{sdp},addIceCandidate:async c=>items.push(c)}
 const ice=iceExchange(pc,{},'192.168.42.23')
 const reply={ack:0,items:[]}
 await ice.accept(reply)
 await ice.accept(reply)
 assert.deepEqual(items,[{sdpMLineIndex:1,candidate:candidate.replace('host.local','192.168.42.23')}])
 assert.equal(pc.remoteDescription.sdp,sdp)
 await iceExchange(pc,{},'203.0.113.10').accept(reply)
 assert.equal(items.length,1)
})

test('HTTPS preview requires negotiated manual video only and does not retain the image in diagnostics',()=>{
 const call={report:startReport(Date.now()),allowPreview:true}
 assert.equal(previewStatus(call,'phone',true),false)
 call.answer=true
 for(const changes of [{routed:true},{auto:true},{direct:{mode:'open'}},{allowPreview:false}]){
  assert.equal(previewStatus({...call,...changes},'phone',true),false)
 }
 assert.equal(previewStatus(call,'host',false),false)
 assert.equal(previewStatus(call,'phone',true),true)
 call.preview.image=Buffer.from('test image')
 assert.equal(previewStatus(call,'host',false),true)
 assert.equal(call.report.events.length,1)
 observe(call.report,'phone',{previewDisplayed:2,image:call.preview.image})
 assert.equal(call.report.phone.previewDisplayed,2)
 assert.doesNotMatch(JSON.stringify(call.report),/Buffer|test image|data:image/)
})
