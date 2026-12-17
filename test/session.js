import test from 'node:test'
import assert from 'node:assert/strict'
import {signalingSession} from '../direct/session.js'

// Synthetic identities, addresses and SDP only.
const MAC='mac-device-1'
const PHONE='phone-device-1'
const OTHER='phone-device-2'
const SESSION='session-0001'
const host=(n=1)=>`candidate:${n} 1 udp 2122260223 192.0.2.10 ${50000+n} typ host`
const srflx=(n=1)=>`candidate:s${n} 1 udp 1686052607 203.0.113.7 ${40000+n} typ srflx raddr 192.0.2.10 rport 50001`
const relay=(n=1)=>host(n).replace('typ host','typ relay')
const sdp=(...candidates)=>['v=0','o=- 1 2 IN IP4 192.0.2.10','s=-','t=0 0',
 'm=application 9 UDP/DTLS/SCTP webrtc-datachannel','a=ice-ufrag:AbC1',
 ...candidates.map(candidate=>'a='+candidate),''].join('\r\n')
const many=(count,first=1)=>Array.from({length:count},(_,i)=>host(first+i))

let clock=1000
const now=()=>clock
const make=(overrides={})=>{
 clock=1000
 return signalingSession({mac:MAC,phone:PHONE,sessionId:SESSION,expiresAt:clock+60000,now,...overrides})
}
const send=(session,identity,seq,type,extra={})=>session.receive(identity,{session:SESSION,seq,type,...extra})

function check(error,prefix,code,marker){
 assert.ok(error instanceof Error)
 assert.equal(error.code,code)
 assert.equal(error.message,prefix+code)
 assert.deepEqual(Object.keys(error),['code'])
 if(marker){
  assert.ok(!error.message.includes(marker))
  assert.ok(!error.code.includes(marker))
  assert.ok(!String(error.stack).includes(marker))
 }
 return true
}
const rejects=(run,code,marker)=>assert.throws(run,error=>check(error,'session: ',code,marker))
const rejectsPolicy=(run,code,marker)=>assert.throws(run,error=>check(error,'ice-policy: ',code,marker))
const active=(sequences={mac:0,phone:0},trickleCandidates={mac:0,phone:0})=>({state:'active',sequences,trickleCandidates})
const cleared={state:'closed',sequences:{mac:0,phone:0},trickleCandidates:{mac:0,phone:0}}

test('carries description and trickle for a bound pair and verifies a direct pair',()=>{
 const s=make()
 assert.equal(send(s,MAC,1,'description',{sdp:sdp(host(1),srflx(1))}),true)
 assert.equal(send(s,PHONE,1,'description',{sdp:sdp()}),true)
 assert.equal(send(s,MAC,2,'trickle',{candidates:[host(2),host(3)]}),true)
 assert.equal(send(s,PHONE,2,'trickle',{candidates:[srflx(2)]}),true)
 assert.equal(s.pairTypesAllowed,false)
 assert.equal(s.selected('host','srflx'),true)
 assert.equal(s.pairTypesAllowed,true)
 assert.deepEqual(s.status(),active({mac:2,phone:2},{mac:2,phone:1}))
})

test('keeps the two sides independent: sequences and candidate budgets',()=>{
 const s=make()
 send(s,MAC,5,'description',{sdp:sdp(host(1))})
 send(s,PHONE,2,'description',{sdp:sdp()})
 rejects(()=>send(s,MAC,5,'trickle',{candidates:[host(2)]}),'stale-sequence')
 rejects(()=>send(s,MAC,4,'hangup'),'stale-sequence')
 rejects(()=>send(s,PHONE,2,'hangup'),'stale-sequence')
 assert.deepEqual(s.status(),active({mac:5,phone:2}))
 send(s,MAC,6,'trickle',{candidates:many(62,2)})
 send(s,PHONE,3,'trickle',{candidates:many(64)})
 send(s,MAC,7,'trickle',{candidates:[host(70)]})
 assert.deepEqual(s.status(),active({mac:7,phone:3},{mac:63,phone:64}))
 rejectsPolicy(()=>send(s,MAC,8,'trickle',{candidates:[host(71)]}),'too-many-candidates')
 assert.equal(s.status().state,'failed')
})

test('a third party cannot describe, trickle or hang up a session',()=>{
 const s=make()
 send(s,PHONE,1,'description',{sdp:sdp()})
 for(const identity of [OTHER,undefined,null,'','phone-device-1 ']){
  for(const message of [{session:SESSION,seq:1,type:'description',sdp:sdp()},
   {session:SESSION,seq:1,type:'trickle',candidates:[host(1)]},{session:SESSION,seq:1,type:'hangup'},
   {session:'other',seq:1,type:'hangup'},{session:SESSION,seq:1,type:'hangup',from:PHONE}]){
   rejects(()=>s.receive(identity,message),'unknown-identity')
  }
 }
 rejects(()=>s.receive(PHONE,{session:SESSION,seq:1,type:'hangup',from:PHONE}),'invalid-message')
 rejects(()=>s.receive(PHONE,{session:SESSION,seq:1,type:'hangup',to:MAC}),'invalid-message')
 assert.deepEqual(s.status(),active({mac:0,phone:1}))
 send(s,PHONE,2,'hangup')
 assert.equal(s.status().state,'closed')
})

test('a message for another session changes nothing',()=>{
 const a=make(),b=make({sessionId:'session-0002'})
 send(a,MAC,1,'description',{sdp:sdp(host(1))})
 b.receive(PHONE,{session:'session-0002',seq:1,type:'description',sdp:sdp()})
 rejects(()=>b.receive(PHONE,{session:SESSION,seq:2,type:'hangup'}),'unknown-session')
 rejects(()=>a.receive(MAC,{session:'session-0002',seq:2,type:'hangup'}),'unknown-session')
 rejects(()=>b.receive(OTHER,{session:SESSION,seq:1,type:'hangup'}),'unknown-identity')
 assert.deepEqual(a.status(),active({mac:1,phone:0}))
 assert.deepEqual(b.status(),active({mac:0,phone:1}))
 send(a,MAC,2,'hangup')
 assert.equal(a.status().state,'closed')
 assert.deepEqual(b.status(),active({mac:0,phone:1}))
 b.receive(PHONE,{session:'session-0002',seq:2,type:'trickle',candidates:[host(1)]})
 assert.deepEqual(b.status(),active({mac:0,phone:2},{mac:0,phone:1}))
})

test('never accepts a selected pair or media from a message',()=>{
 const s=make()
 send(s,MAC,1,'description',{sdp:sdp(host(1))})
 send(s,PHONE,1,'description',{sdp:sdp()})
 for(const type of ['selected','pair','selectedPair','candidate-pair','stats','media','audio','video','screen',
  'description ','__proto__','constructor']){
  rejects(()=>send(s,MAC,2,type,{localCandidateType:'host',remoteCandidateType:'host'}),'unknown-type')
  rejects(()=>send(s,PHONE,2,type),'unknown-type')
 }
 const extras=[{selectedPair:{local:'host',remote:'host'}},{localCandidateType:'host',remoteCandidateType:'relay'},
  {media:'audio'},{audio:true},{video:'screen'},{screen:'x'},{frames:'x'},{sdpMedia:'x'},{data:'x'}]
 for(const extra of extras){
  rejects(()=>send(s,MAC,2,'description',{sdp:sdp(),...extra}),'invalid-message')
  rejects(()=>send(s,MAC,2,'trickle',{candidates:[],...extra}),'invalid-message')
  rejects(()=>send(s,PHONE,2,'hangup',extra),'invalid-message')
 }
 rejects(()=>send(s,MAC,2,'trickle',{candidates:[],sdp:sdp()}),'invalid-message')
 rejects(()=>send(s,PHONE,2,'hangup',{sdp:sdp()}),'invalid-message')
 rejects(()=>send(s,MAC,2,'description',{sdp:sdp(),candidates:[host(1)]}),'invalid-message')
 assert.equal(s.pairTypesAllowed,false)
 assert.deepEqual(s.status(),active({mac:1,phone:1}))
 assert.equal(s.selected('host','host'),true)
 assert.equal(s.pairTypesAllowed,true)
})

test('rejects a malformed envelope without touching the session',()=>{
 const s=make()
 const hangup={session:SESSION,seq:1,type:'hangup'}
 for(const message of [undefined,null,42,'hangup',true,[],[hangup],new Date(),
  new (class Message{constructor(){Object.assign(this,hangup)}})(),Buffer.from('{}')]){
  rejects(()=>s.receive(MAC,message),'invalid-message')
 }
 rejects(()=>s.receive(MAC,{}),'unknown-session')
 rejects(()=>s.receive(MAC,{session:SESSION}),'unknown-type')
 rejects(()=>s.receive(MAC,{session:SESSION,seq:1}),'unknown-type')
 for(const message of [{session:SESSION,type:'hangup'},{session:SESSION,seq:1,type:'hangup',extra:1},
  {session:SESSION,seq:1,type:'description'},{session:SESSION,seq:1,type:'trickle'},
  {[Symbol('extra')]:1,...hangup},
  JSON.parse('{"session":"'+SESSION+'","seq":1,"type":"hangup","__proto__":{"from":"x"}}')]){
  rejects(()=>s.receive(MAC,message),'invalid-message')
 }
 for(const seq of [0,-1,1.5,'1',NaN,Infinity,null,undefined,2**53,1n]){
  rejects(()=>s.receive(MAC,{session:SESSION,seq,type:'hangup'}),'invalid-sequence')
 }
 assert.deepEqual(s.status(),active())
 assert.equal(s.receive(MAC,Object.assign(Object.create(null),hangup)),true)
 assert.equal(s.status().state,'closed')
})

test('hangup from either side closes the session and clears its state',()=>{
 for(const side of [MAC,PHONE]){
  const s=make()
  send(s,MAC,1,'description',{sdp:sdp(host(1))})
  send(s,PHONE,1,'description',{sdp:sdp()})
  send(s,side,2,'trickle',{candidates:[host(2)]})
  assert.equal(s.selected('host','host'),true)
  assert.equal(s.pairTypesAllowed,true)
  assert.equal(send(s,side,3,'hangup'),true)
  assert.deepEqual(s.status(),cleared)
  assert.equal(s.pairTypesAllowed,false)
  rejects(()=>send(s,side,4,'hangup'),'session-closed')
  rejects(()=>send(s,MAC,9,'trickle',{candidates:[host(3)]}),'session-closed')
  rejects(()=>s.selected('host','host'),'session-closed')
 }
 const s=make()
 send(s,MAC,1,'description',{sdp:sdp()})
 s.close()
 s.close()
 assert.deepEqual(s.status(),cleared)
 rejects(()=>send(s,PHONE,1,'hangup'),'session-closed')
})

test('expires by the injected clock and clears its state',()=>{
 const s=make()
 send(s,MAC,1,'description',{sdp:sdp(host(1))})
 send(s,PHONE,1,'description',{sdp:sdp()})
 clock+=59999
 send(s,MAC,2,'trickle',{candidates:[host(2)]})
 assert.equal(s.status().state,'active')
 clock+=1
 assert.equal(s.pairTypesAllowed,false)
 assert.deepEqual(s.status(),{...cleared,state:'expired'})
 rejects(()=>send(s,MAC,3,'trickle',{candidates:[host(3)]}),'session-expired')
 rejects(()=>send(s,PHONE,1,'hangup'),'session-expired')
 rejects(()=>s.selected('host','host'),'session-expired')
 rejects(()=>s.receive(OTHER,{session:SESSION,seq:1,type:'hangup'}),'unknown-identity')
 rejects(()=>s.receive(PHONE,{session:'other',seq:1,type:'hangup'}),'unknown-session')
 s.close()
 assert.equal(s.status().state,'expired')
})

test('a clock that stops returning a time expires the session',()=>{
 let broken=false
 const s=signalingSession({mac:MAC,phone:PHONE,sessionId:SESSION,expiresAt:2000,now:()=>broken?NaN:1000})
 send(s,MAC,1,'description',{sdp:sdp()})
 broken=true
 rejects(()=>send(s,PHONE,1,'hangup'),'session-expired')
 assert.equal(s.status().state,'expired')
})

test('the candidate budget is cumulative per peer and a violation fails the session',()=>{
 const s=make()
 send(s,MAC,1,'description',{sdp:sdp(host(1),srflx(1))})
 send(s,PHONE,1,'description',{sdp:sdp()})
 send(s,MAC,2,'trickle',{candidates:many(60,2)})
 send(s,MAC,3,'trickle',{candidates:[host(70),host(71)]})
 assert.equal(s.status().state,'active')
 send(s,PHONE,2,'trickle',{candidates:many(64)})
 rejectsPolicy(()=>send(s,MAC,4,'trickle',{candidates:[host(72)]}),'too-many-candidates')
 assert.deepEqual(s.status(),{...cleared,state:'failed'})
 assert.equal(s.pairTypesAllowed,false)
 rejects(()=>send(s,PHONE,3,'hangup'),'session-failed')
})

test('a relay or a negotiation error from a bound side fails the session',()=>{
 const described=s=>{
  send(s,MAC,1,'description',{sdp:sdp(host(1))})
  send(s,PHONE,1,'description',{sdp:sdp()})
  s.selected('prflx','host')
 }
 const cases=[
  [()=>{},s=>send(s,MAC,1,'description',{sdp:sdp(relay(1))}),'relay-not-allowed'],
  [described,s=>send(s,PHONE,2,'trickle',{candidates:[host(1),relay(2)]}),'relay-not-allowed'],
  [described,s=>send(s,MAC,2,'description',{sdp:sdp()}),'duplicate-description'],
  [()=>{},s=>send(s,MAC,1,'description',{sdp:42}),'invalid-input'],
  [described,s=>send(s,PHONE,2,'trickle',{candidates:host(1)}),'invalid-input'],
  [described,s=>s.selected('host','relay'),'relay-not-allowed'],
  [described,s=>s.selected('host',undefined),'missing-pair-type'],
  [()=>{},s=>send(s,MAC,1,'trickle',{candidates:[host(1)]}),'missing-description'],
  [()=>{},s=>s.selected('host','host'),'incomplete-negotiation']
 ]
 for(const [prepare,violate,code] of cases){
  const s=make()
  prepare(s)
  assert.equal(s.status().state,'active')
  assert.throws(()=>violate(s),error=>{
   // Negotiation errors are fixed strings without a code; policy errors carry one.
   assert.equal(error.code||error.message,code)
   assert.match(error.message,/^(session: [a-z-]+|ice-policy: [a-z-]+|incomplete-negotiation|negotiation-closed|invalid-side)$/)
   assert.ok(!/192\.0\.2|203\.0\.113/.test(error.message))
   return true
  })
  assert.equal(s.status().state,'failed')
  assert.equal(s.pairTypesAllowed,false)
  rejects(()=>send(s,PHONE,9,'hangup'),'session-failed')
 }
})

test('errors are fixed and never carry the input',()=>{
 const marker='MARKER-7f3a9c'
 const cases=[
  [()=>make().receive(marker,{session:SESSION,seq:1,type:'hangup'}),'unknown-identity'],
  [()=>make().receive(MAC,{session:marker,seq:1,type:'hangup'}),'unknown-session'],
  [()=>make().receive(MAC,{session:SESSION,seq:1,type:marker}),'unknown-type'],
  [()=>make().receive(MAC,{session:SESSION,seq:1,type:'hangup',[marker]:1}),'invalid-message'],
  [()=>make().receive(MAC,{session:SESSION,seq:marker,type:'hangup'}),'invalid-sequence'],
  [()=>make().receive(MAC,{session:SESSION,seq:1,type:'description',sdp:marker+'\0'}),'invalid-character'],
  [()=>make().receive(MAC,{session:SESSION,seq:1,type:'description',sdp:'v=0\r\na=candidate:1 1 udp 1 '+marker+' 1 typ host'}),'invalid-field'],
  [()=>{
   const s=make()
   send(s,MAC,1,'description',{sdp:sdp()})
   return s.receive(MAC,{session:SESSION,seq:2,type:'trickle',candidates:[marker]})
  },'invalid-structure'],
  [()=>signalingSession({mac:marker,phone:marker,sessionId:SESSION,expiresAt:2000,now}),'invalid-session']
 ]
 for(const [run,code] of cases){
  assert.throws(run,error=>{
   assert.match(error.message,/^(session|ice-policy): [a-z-]+$/)
   assert.equal(error.code,code)
   assert.deepEqual(Object.keys(error),['code'])
   assert.ok(!error.message.includes(marker))
   assert.ok(!error.code.includes(marker))
   assert.ok(!String(error.stack).includes(marker))
   return true
  })
 }
})

test('binds a distinct pair, a session id and a future expiry',()=>{
 clock=1000
 const base={mac:MAC,phone:PHONE,sessionId:SESSION,expiresAt:clock+1,now}
 for(const options of [undefined,{},{...base,phone:MAC},{...base,mac:''},{...base,phone:42},{...base,mac:null},
  {...base,sessionId:''},{...base,sessionId:42},{...base,expiresAt:clock},{...base,expiresAt:clock-1},
  {...base,expiresAt:NaN},{...base,expiresAt:'1'},{...base,now:null},{...base,now:()=>NaN},
  {...base,mac:'m'.repeat(129)}]){
  rejects(()=>signalingSession(options),'invalid-session')
 }
 assert.equal(make({phone:OTHER}).receive(OTHER,{session:SESSION,seq:1,type:'hangup'}),true)
 assert.equal(make().receive(MAC,{session:SESSION,seq:1,type:'hangup'}),true)
 const real=signalingSession({mac:MAC,phone:PHONE,sessionId:SESSION,expiresAt:Date.now()+60000})
 assert.equal(real.receive(MAC,{session:SESSION,seq:1,type:'description',sdp:sdp()}),true)
})

test('clock rollback cannot extend a verified session or restore it later',()=>{
 const session=make()
 send(session,MAC,1,'description',{sdp:sdp(host())})
 send(session,PHONE,1,'description',{sdp:sdp(host())})
 clock+=3000
 session.selected('host','host')
 assert.equal(session.pairTypesAllowed,true)
 clock--
 assert.equal(session.pairTypesAllowed,false)
 clock+=2000
 rejects(()=>send(session,PHONE,2,'hangup'),'session-expired')
 assert.deepEqual(session.status(),{...cleared,state:'expired'})
})
