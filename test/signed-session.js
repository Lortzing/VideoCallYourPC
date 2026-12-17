import test from 'node:test'
import assert from 'node:assert/strict'
import {createHash,createSign,generateKeyPairSync} from 'node:crypto'
import {PROTOCOL,signingInput,signedSession} from '../direct/signed-session.js'

// Synthetic keys, addresses and SDP only.
const SESSION='session-0001'
const EXPIRES=61000
const CRLF=String.fromCharCode(13,10)
let clock=1000
const now=()=>clock

function keyPair(){
 const {publicKey,privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'})
 const jwk=publicKey.export({format:'jwk'})
 const key=Buffer.concat([Buffer.from([4]),Buffer.from(jwk.x,'base64url'),Buffer.from(jwk.y,'base64url')])
 return {publicKey:key,privateKey}
}
const MAC=keyPair(),PHONE=keyPair(),OTHER=keyPair(),OTHER2=keyPair()
const PAIR={mac:MAC,phone:PHONE}

const json=value=>Buffer.from(JSON.stringify(value),'utf8')
const host=(n=1)=>`candidate:${n} 1 udp 2122260223 192.0.2.10 ${50000+n} typ host`
const relay=(n=1)=>host(n).replace('typ host','typ relay')
const sdp=(...candidates)=>['v=0','o=- 1 2 IN IP4 192.0.2.10','s=-','t=0 0',
 'm=application 9 UDP/DTLS/SCTP webrtc-datachannel','a=ice-ufrag:AbC1',
 ...candidates.map(candidate=>'a='+candidate),''].join(CRLF)
const description=(seq,text=sdp(),session=SESSION)=>json({session,seq,type:'description',sdp:text})
const trickle=(seq,candidates,session=SESSION)=>json({session,seq,type:'trickle',candidates})
const hangup=(seq,session=SESSION)=>json({session,seq,type:'hangup'})

function envelope(role,message,{pair=PAIR,session=SESSION,expiresAt=EXPIRES,protocol=PROTOCOL,
 signer=pair[role].privateKey,encoding='der'}={}){
 const input=signingInput({protocol,role,macKey:pair.mac.publicKey,phoneKey:pair.phone.publicKey,session,expiresAt,message})
 const signature=createSign('sha256').update(input).sign({key:signer,dsaEncoding:encoding})
 return {protocol,role,session,expiresAt,signature,message}
}
const config=(overrides={})=>({macKey:MAC.publicKey,phoneKey:PHONE.publicKey,sessionId:SESSION,expiresAt:EXPIRES,now,...overrides})
function make(overrides={}){
 clock=1000
 return signedSession(config(overrides))
}
const flip=(buffer,index=5)=>{
 const out=Buffer.from(buffer)
 out[index]^=1
 return out
}
const active=(sequences={mac:0,phone:0},trickleCandidates={mac:0,phone:0})=>({state:'active',sequences,trickleCandidates})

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
const rejects=(run,code,marker)=>assert.throws(run,error=>check(error,'signed-session: ',code,marker))
const rejectsSession=(run,code)=>assert.throws(run,error=>check(error,'session: ',code))
const rejectsPolicy=(run,code)=>assert.throws(run,error=>check(error,'ice-policy: ',code))

test('loads two distinct X9.63 P-256 keys from trusted config',()=>{
 const s=make()
 assert.equal(s.protocol,PROTOCOL)
 assert.equal(s.macFingerprint,createHash('sha256').update(MAC.publicKey).digest('hex'))
 assert.equal(s.phoneFingerprint,createHash('sha256').update(PHONE.publicKey).digest('hex'))
 assert.notEqual(s.macFingerprint,s.phoneFingerprint)
 // (1,1) and (1,2) are not on P-256, unlike a random bit flip of a real key.
 const point=(x,y)=>{
  const p=Buffer.alloc(65,0)
  p[0]=4
  p.writeUInt32BE(x,29)
  p.writeUInt32BE(y,61)
  return p
 }
 rejects(()=>signedSession(),'invalid-config')
 rejects(()=>signedSession({}),'invalid-config')
 for(const options of [{macKey:PHONE.publicKey},{phoneKey:MAC.publicKey},
  {macKey:MAC.publicKey.subarray(0,64)},{macKey:Buffer.concat([MAC.publicKey,Buffer.from([0])])},
  {macKey:Buffer.concat([Buffer.from([2]),MAC.publicKey.subarray(1)])},
  {macKey:Buffer.concat([Buffer.from([0]),MAC.publicKey.subarray(1)])},
  {macKey:point(1,1)},{macKey:point(1,2)},{macKey:point(0,0)},{macKey:Buffer.concat([Buffer.from([4]),Buffer.alloc(64)])},
  {macKey:MAC.publicKey.toString('hex')},{macKey:[...MAC.publicKey]},{macKey:42},{macKey:null},{phoneKey:undefined},
  {sessionId:''},{sessionId:42},{sessionId:'s'.repeat(129)},{sessionId:String.fromCharCode(0xd800)},
  {expiresAt:1000},{expiresAt:500},{expiresAt:NaN},{expiresAt:1.5},{expiresAt:-1},{expiresAt:'1'},
  {now:null},{now:()=>NaN}]){
  rejects(()=>signedSession({...config(),...options}),'invalid-config')
 }
})

test('verifies a signed description, trickle and hangup for both roles',()=>{
 const s=make()
 assert.equal(s.receive(envelope('mac',description(1,sdp(host(1))))),true)
 assert.equal(s.receive(envelope('phone',description(1,sdp()))),true)
 assert.equal(s.receive(envelope('mac',trickle(2,[host(2),host(3)]))),true)
 assert.equal(s.receive(envelope('phone',trickle(2,[host(4)]))),true)
 assert.equal(s.pairTypesAllowed,false)
 assert.equal(s.selected('host','srflx'),true)
 assert.equal(s.pairTypesAllowed,true)
 s.pathLost()
 assert.equal(s.pairTypesAllowed,false)
 assert.equal(s.verifiedDirect,undefined)
 assert.deepEqual(s.status(),active({mac:2,phone:2},{mac:2,phone:1}))
 assert.equal(s.receive(envelope('phone',hangup(3))),true)
 assert.equal(s.status().state,'closed')
 assert.equal(s.pairTypesAllowed,false)
})

test('rejects a malformed envelope without touching the session',()=>{
 const s=make()
 s.receive(envelope('mac',description(1,sdp(host(1)))))
 const valid=envelope('phone',description(1,sdp()))
 const {signature,message}=valid
 const malformed=[
  undefined,null,42,'envelope',true,[],[valid],new Date(),Buffer.from('{}'),
  {...valid,extra:1},{...valid,from:'phone'},{...valid,identity:valid.role},{...valid,key:MAC.publicKey},
  {protocol:valid.protocol,role:valid.role,session:valid.session,expiresAt:valid.expiresAt,signature},
  {protocol:valid.protocol,role:valid.role,session:valid.session,expiresAt:valid.expiresAt,message},
  {...valid,protocol:42},{...valid,protocol:''},{...valid,protocol:'p'.repeat(65)},
  {...valid,role:42},{...valid,role:null},
  {...valid,session:42},{...valid,session:''},{...valid,session:String.fromCharCode(0xd800)},{...valid,session:'s'.repeat(129)},
  {...valid,expiresAt:'61000'},{...valid,expiresAt:1.5},{...valid,expiresAt:-1},{...valid,expiresAt:NaN},
  {...valid,signature:signature.toString('hex')},{...valid,signature:signature.subarray(0,7)},
  {...valid,signature:Buffer.concat([signature,Buffer.alloc(80)])},{...valid,signature:Buffer.alloc(0)},{...valid,signature:null},
  {...valid,message:message.toString('utf8')},{...valid,message:Buffer.alloc(0)},{...valid,message:null},
  {...valid,message:Buffer.alloc(131073)},
  {...valid,[Symbol('extra')]:1},
  new (class Envelope{constructor(){Object.assign(this,valid)}})()
 ]
 for(const bad of malformed)rejects(()=>s.receive(bad),'invalid-envelope')
 for(const role of ['Mac','attacker','','mac ','__proto__','phone'+String.fromCharCode(10)]){
  rejects(()=>s.receive({...valid,role}),'invalid-role')
 }
 assert.deepEqual(s.status(),active({mac:1,phone:0}))
 assert.equal(s.receive(valid),true)
})

test('rejects a tampered envelope, a tampered message and a wrong key or role',()=>{
 const s=make()
 s.receive(envelope('mac',description(1,sdp(host(1)))))
 const valid=envelope('phone',description(1,sdp()))
 const forged=[
  {...valid,message:flip(valid.message,10)},
  {...valid,message:description(1,sdp(host(9)))},
  {...valid,message:trickle(1,[host(1)])},
  {...valid,session:'session-0002'},
  {...valid,expiresAt:EXPIRES+1},
  {...valid,protocol:'vcdirect/2'},
  {...valid,role:'mac'},
  {...valid,signature:flip(valid.signature)},
  {...valid,signature:valid.signature.subarray(0,valid.signature.length-1)},
  envelope('phone',description(1,sdp()),{encoding:'ieee-p1363'}),
  envelope('mac',description(1,sdp()),{signer:PHONE.privateKey}),
  envelope('phone',description(1,sdp()),{signer:MAC.privateKey}),
  envelope('phone',description(1,sdp()),{pair:{mac:OTHER,phone:PHONE}}),
  envelope('mac',description(1,sdp()),{pair:{mac:MAC,phone:OTHER}}),
  envelope('phone',description(1,sdp()),{pair:{mac:OTHER,phone:OTHER2}}),
  envelope('mac',description(1,sdp()),{signer:OTHER.privateKey})
 ]
 for(const bad of forged)rejects(()=>s.receive(bad),'bad-signature')
 assert.deepEqual(s.status(),active({mac:1,phone:0}))
 assert.equal(s.receive(valid),true)
})

test('a replayed envelope is refused by the session and a re-sequenced copy by the signature',()=>{
 const s=make()
 const first=envelope('mac',description(1,sdp(host(1))))
 const second=envelope('mac',trickle(2,[host(2)]))
 assert.equal(s.receive(first),true)
 assert.equal(s.receive(second),true)
 rejectsSession(()=>s.receive(first),'stale-sequence')
 rejectsSession(()=>s.receive(second),'stale-sequence')
 rejects(()=>s.receive({...second,message:trickle(3,[host(3)])}),'bad-signature')
 assert.deepEqual(s.status(),active({mac:2,phone:0},{mac:1,phone:0}))
 assert.equal(s.receive(envelope('mac',trickle(3,[host(3)]))),true)
})

test('an envelope signed for another session, pair, expiry or protocol is refused',()=>{
 const a=make(),b=make({sessionId:'session-0002'})
 const forB=envelope('phone',description(1,sdp(),'session-0002'),{session:'session-0002'})
 rejects(()=>a.receive(forB),'unknown-session')
 assert.equal(b.receive(forB),true)
 rejects(()=>a.receive(envelope('mac',description(1,sdp()),{pair:{mac:OTHER,phone:PHONE}})),'bad-signature')
 rejects(()=>a.receive(envelope('mac',description(2,sdp()),{expiresAt:EXPIRES+1000})),'expiry-mismatch')
 rejects(()=>a.receive(envelope('mac',description(2,sdp()),{protocol:'vcdirect/9'})),'unsupported-protocol')
 assert.deepEqual(a.status(),active())
 assert.equal(a.receive(envelope('mac',description(1,sdp(host(1))))),true)
})

test('expires by the injected clock',()=>{
 const s=make()
 assert.equal(s.receive(envelope('mac',description(1,sdp(host(1))))),true)
 clock=EXPIRES
 rejectsSession(()=>s.receive(envelope('phone',description(1,sdp()))),'session-expired')
 assert.equal(s.status().state,'expired')
 assert.equal(s.pairTypesAllowed,false)
})

test('accepts only strict UTF-8 JSON as the message',()=>{
 const s=make()
 s.receive(envelope('mac',description(1,sdp(host(1)))))
 const tail=Buffer.from('{"session":"'+SESSION+'","seq":1,"type":"hangup"','utf8')
 const undecodable=[
  Buffer.from([0x7b,0xff,0x7d]),
  Buffer.from([0x7b,0x22,0x73,0x22,0x3a,0x22,0xed,0xa0,0x80,0x22,0x7d]),
  tail,
  Buffer.from('not json'),
  Buffer.from(String.fromCharCode(0xfeff)+'{}'),
  Buffer.from('{} trailing'),
  Buffer.from('{"a":1}{"b":2}'),
  Buffer.from("{'a':1}"),
  Buffer.from([0]),
  Buffer.from('{"session":"'+SESSION+'","seq":1,"seq":1,"type":"hangup"}'),
  Buffer.from('{"session":"'+SESSION+'","seq":1,"type":"hangup","type":"description","sdp":"v=0"}'),
  Buffer.from('{"session":"'+SESSION+'","seq":1,"type":"hangup","type":"description","sdp":"v=0"}'),
  Buffer.from('{"session":"'+SESSION+'","seq":1,"type":"hangup","sessio'+String.fromCharCode(110)+'":"x"}')
 ]
 for(const message of undecodable)rejects(()=>s.receive(envelope('phone',message)),'invalid-message')
 for(const message of [Buffer.from('[]'),Buffer.from('42'),Buffer.from('"hangup"'),Buffer.from('null'),Buffer.from('true'),
  Buffer.from('{"session":"'+SESSION+'","seq":1,"type":"hangup","__proto__":{"from":"x"}}')]){
  rejectsSession(()=>s.receive(envelope('phone',message)),'invalid-message')
 }
 rejectsSession(()=>s.receive(envelope('phone',json({s:String.fromCharCode(0xd800)}))),'unknown-session')
 assert.deepEqual(s.status(),active({mac:1,phone:0}))
 assert.equal(s.receive(envelope('phone',hangup(1))),true)
})

test('a message cannot assert its own identity',()=>{
 const s=make()
 for(const extra of [{from:'phone'},{to:'mac'},{identity:'x'},{role:'phone'},{key:'x'},{fingerprint:'x'}]){
  rejectsSession(()=>s.receive(envelope('phone',json({session:SESSION,seq:1,type:'hangup',...extra}))),'invalid-message')
 }
 assert.deepEqual(s.status(),active())
 assert.equal(s.receive(envelope('mac',hangup(1))),true)
 assert.equal(s.status().state,'closed')
})

test('signature failures leave a normal session untouched',()=>{
 const s=make()
 s.receive(envelope('mac',description(1,sdp(host(1)))))
 s.receive(envelope('phone',description(1,sdp())))
 const before=s.status()
 const valid=envelope('mac',trickle(2,[host(2)]))
 const failures=[
  envelope('mac',trickle(2,[host(2)]),{signer:OTHER.privateKey}),
  envelope('mac',trickle(2,[host(2)]),{signer:PHONE.privateKey}),
  {...valid,message:flip(valid.message,20)},
  {...valid,signature:flip(valid.signature,10)},
  {...valid,session:'session-0002'},
  {...valid,role:'phone'},
  envelope('phone',hangup(2),{pair:{mac:OTHER,phone:PHONE}})
 ]
 for(const bad of failures)rejects(()=>s.receive(bad),'bad-signature')
 rejects(()=>s.receive({...valid,extra:1}),'invalid-envelope')
 assert.deepEqual(s.status(),before)
 assert.equal(s.receive(valid),true)
 assert.equal(s.receive(envelope('phone',trickle(2,[host(3)]))),true)
 assert.equal(s.selected('host','host'),true)
 assert.equal(s.pairTypesAllowed,true)
})

test('a signed message that breaks the direct policy fails the session',()=>{
 const s=make()
 s.receive(envelope('mac',description(1,sdp(host(1)))))
 s.receive(envelope('phone',description(1,sdp())))
 assert.equal(s.selected('host','host'),true)
 rejectsPolicy(()=>s.receive(envelope('phone',trickle(2,[host(1),relay(2)]))),'relay-not-allowed')
 assert.equal(s.status().state,'failed')
 assert.equal(s.pairTypesAllowed,false)
 rejectsSession(()=>s.receive(envelope('mac',hangup(2))),'session-failed')
})

test('errors are fixed and never carry the input',()=>{
 const marker='MARKER-7f3a9c'
 const valid=envelope('phone',hangup(1))
 const cases=[
  [()=>make().receive({...valid,protocol:marker}),'signed-session: ','bad-signature'],
  [()=>make().receive({...valid,session:marker}),'signed-session: ','bad-signature'],
  [()=>make().receive({...valid,role:marker}),'signed-session: ','invalid-role'],
  [()=>make().receive({...valid,expiresAt:marker}),'signed-session: ','invalid-envelope'],
  [()=>make().receive({...valid,signature:Buffer.from(marker)}),'signed-session: ','bad-signature'],
  [()=>make().receive({...valid,message:Buffer.from(marker)}),'signed-session: ','bad-signature'],
  [()=>make().receive({...valid,[marker]:1}),'signed-session: ','invalid-envelope'],
  [()=>make().receive(envelope('phone',Buffer.from(marker))),'signed-session: ','invalid-message'],
  [()=>make().receive(envelope('phone',json({session:SESSION,seq:1,type:'hangup',[marker]:1}))),'session: ','invalid-message'],
  [()=>signedSession({...config(),macKey:marker}),'signed-session: ','invalid-config'],
  [()=>signedSession({...config(),sessionId:marker+marker,expiresAt:1000}),'signed-session: ','invalid-config']
 ]
 for(const [run,prefix,code] of cases){
  assert.throws(run,error=>{
   assert.ok(error instanceof Error)
   assert.equal(error.code,code)
   assert.equal(error.message,prefix+code)
   assert.deepEqual(Object.keys(error),['code'])
   assert.ok(!error.message.includes(marker))
   assert.ok(!error.code.includes(marker))
   assert.ok(!String(error.stack).includes(marker))
   return true
  })
 }
})

test('pins the signed byte layout',()=>{
 const message=Buffer.from('{"a":1}')
 const input=signingInput({role:'mac',macKey:MAC.publicKey,phoneKey:PHONE.publicKey,session:'s',expiresAt:7,message})
 const field=value=>{
  const data=Buffer.isBuffer(value)?value:Buffer.from(value,'utf8')
  const out=Buffer.alloc(4+data.length)
  out.writeUInt32BE(data.length,0)
  data.copy(out,4)
  return out
 }
 const expected=Buffer.concat([field('vcdirect-sig/1'),field('vcdirect/1'),field('mac'),
  field(createHash('sha256').update(MAC.publicKey).digest()),
  field(createHash('sha256').update(PHONE.publicKey).digest()),
  field('s'),Buffer.from([0,0,0,0,0,0,0,7]),field(message)])
 assert.deepEqual(input,expected)
 const parts=(role,session,text)=>signingInput({role,macKey:MAC.publicKey,phoneKey:PHONE.publicKey,session,expiresAt:1,message:Buffer.from(text)})
 assert.notDeepEqual(parts('mac','ab','c'),parts('mac','a','bc'))
 assert.notDeepEqual(parts('mac','s','x'),parts('phone','s','x'))
 assert.notDeepEqual(parts('mac','s','x'),parts('mac','s','y'))
 rejects(()=>signingInput({role:'mac',macKey:MAC.publicKey,phoneKey:MAC.publicKey,session:'s',expiresAt:1,message}),'invalid-config')
 rejects(()=>signingInput({role:'mac',macKey:MAC.publicKey,phoneKey:PHONE.publicKey,session:'s',expiresAt:1,message:'text'}),'invalid-envelope')
 rejects(()=>signingInput({role:'mac',macKey:MAC.publicKey,phoneKey:PHONE.publicKey,session:'s',expiresAt:1.5,message}),'invalid-envelope')
 rejects(()=>signingInput({role:'attacker',macKey:MAC.publicKey,phoneKey:PHONE.publicKey,session:'s',expiresAt:1,message}),'invalid-role')
})
