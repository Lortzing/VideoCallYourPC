import test from 'node:test'
import assert from 'node:assert/strict'
import {generateKeyPairSync,sign} from 'node:crypto'
import {listenLocal} from '../direct/rendezvous.js'
import {signingInput} from '../direct/signed-session.js'
import {client} from './rendezvous-client.js'

function key(){
 const {publicKey,privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'})
 return {raw:publicKey.export({format:'der',type:'spki'}).subarray(-65),privateKey}
}
const mac=key(),phone=key(),other=key()
async function setup(t){
 let time=1000
 const server=await listenLocal({macKey:mac.raw,now:()=>time})
 t.after(()=>server.close())
 function pair(device=phone,id=server.bind(device.raw)){
  const c=client(server.url,id)
  function send(action,ticket,message,who=ticket.role==='mac'?mac:device){
   const input=signingInput({...ticket,message,macKey:mac.raw,phoneKey:device.raw})
   return c.deliver(action,ticket,message,sign('sha256',input,who.privateKey))
  }
  async function poll(operation){
   const ticket=await c.challenge(operation)
   return send('presence',ticket,Buffer.from('vcdirect-presence/1/'+operation))
  }
  function signal(call,role,sdp){
   const payload=sdp?{sdp,seq:1,session:call.session,type:'description'}:{seq:2,session:call.session,type:'hangup'}
   return send('signal',{...call,role},Buffer.from(JSON.stringify(payload)))
  }
  return {...c,id,poll,send,signal}
 }
 return {server,pair,advance:ms=>time+=ms}
}
const offer=['v=0','m=application 9 UDP/DTLS/SCTP webrtc-datachannel',
 'a=fingerprint:sha-256 '+'AA:'.repeat(31)+'AA','a=setup:actpass','a=sctp-port:5000',
 'a=candidate:1 1 udp 123 192.0.2.1 51000 typ host',''].join('\r\n')
const answer=offer.replace('actpass','active')
test('two authenticated polls, signed data-only offer and answer, replay and hangup',async t=>{
 const p=(await setup(t)).pair()
 await assert.rejects(p.poll('dial'),/offline/)
 await p.poll('register')
 const call=await p.poll('dial')
 assert.ok((await p.poll('register')).call.session===call.session)
 await assert.rejects(p.signal(call,'phone',answer),/rejected/)
 await p.signal(call,'mac',offer)
 await assert.rejects(p.signal(call,'mac',offer),/rejected/)
 const received=(await p.poll('lookup')).call.packet
 assert.ok(JSON.parse(Buffer.from(received.message,'base64')).sdp===offer)
 assert.ok(!(await p.poll('register')).call.packet)
 await p.signal(call,'phone',answer)
 const reply=(await p.poll('register')).call.packet
 assert.ok(JSON.parse(Buffer.from(reply.message,'base64')).sdp===answer)
 await p.signal(call,'phone')
 assert.ok(!(await p.poll('lookup')).call)
 await assert.rejects(p.signal(call,'mac',offer),/rejected/)
})
for(const first of ['lookup','register']){
 test(`expired offer clears on first ${first} without hangup and permits same-phone redial`,async t=>{
  const {pair,advance}=await setup(t),p=pair()
  await p.poll('register')
  const old=await p.poll('dial')
  await p.signal(old,'mac',offer)
  advance(29999)
  assert.ok((await p.poll('lookup')).call?.packet)
  await assert.rejects(p.poll('dial'),/busy/)
  advance(1)
  assert.ok((await p.poll(first)).call===null)
  const next=await p.poll('dial')
  assert.ok(next.session!==old.session)
  await assert.rejects(p.signal(old,'phone',answer),/rejected/)
  const current=(await p.poll('register')).call
  assert.ok(current.session===next.session && current.packet===null)
  assert.ok((await p.poll('lookup')).call.packet===null)
 })
}
test('busy, expiry, revocation, re-pair and offline remove pending data',async t=>{
 const {server,pair,advance}=await setup(t),p=pair(),q=pair(other)
 await p.poll('register')
 await q.poll('register')
 const call=await p.poll('dial')
 await p.signal(call,'mac',offer)
 await assert.rejects(q.poll('dial'),/busy/)
 assert.ok(!(await q.poll('lookup')).call)
 advance(30000)
 assert.ok(!(await p.poll('lookup')).call)
 await q.poll('dial')
 server.revoke(q.id)
 await assert.rejects(q.poll('lookup'),/rejected/)
 await p.poll('dial')
 await p.poll('offline')
 assert.ok(!(await p.poll('register')).call)
 const r=pair()
 await assert.rejects(p.poll('lookup'),/rejected/)
 assert.ok(!(await r.poll('lookup')).online)
})
test('wrong signer, consumed challenge, media, relay and malformed HTTP fail closed',async t=>{
 const {server,pair}=await setup(t),p=pair()
 const ticket=await p.challenge('register'),msg=Buffer.from('vcdirect-presence/1/register')
 await assert.rejects(p.send('presence',ticket,msg,other),/rejected/)
 await p.send('presence',ticket,msg)
 await assert.rejects(p.send('presence',ticket,msg),/rejected/)
 const call=await p.poll('dial')
 for(const sdp of ['v=0',offer+'a=payload:ignored\r\n',offer+'s=-\r\ns=-\r\n',offer+'m=video 9 RTP/AVP 0\r\n',answer,offer.replace('typ host','typ relay')]){
  await assert.rejects(p.signal(call,'mac',sdp),/rejected/)
 }
 assert.ok(!(await p.poll('lookup')).call)
 for(const body of ['{','{"id":"x","id":"'+p.id+'","action":"challenge","operation":"dial"}','x'.repeat(180225)]){
  const res=await fetch(server.url,{method:'POST',headers:{'content-type':'application/json'},body})
  assert.equal(res.status,400)
  assert.ok((await res.text())==='{"error":"rejected"}')
 }
})

test('renewing an expired Mac lease cannot resurrect a younger offer',async t=>{
 const {pair,advance}=await setup(t),p=pair()
 await p.poll('register')
 advance(80000)
 const call=await p.poll('dial')
 assert.equal(call.expiresAt,91000)
 await p.signal(call,'mac',offer)
 advance(10000)
 assert.ok(!(await p.poll('register')).call)
 assert.ok(!(await p.poll('lookup')).call)
 await assert.rejects(p.signal(call,'phone',answer),/rejected/)
 await p.poll('dial')
})

test('explicit phone key rotation invalidates old route, call and pending polls only',async t=>{
 const {server,pair}=await setup(t),old=pair(),otherPair=pair(other),replacement=key()
 await old.poll('register')
 await otherPair.poll('register')
 const before=await old.poll('dial')
 await old.signal(before,'mac',offer)
 const pending=await old.challenge('lookup')
 assert.throws(()=>server.replace(old.id,other.raw))
 const next=pair(replacement,server.replace(old.id,replacement.raw))
 await assert.rejects(old.send('presence',pending,Buffer.from('vcdirect-presence/1/lookup')),/rejected/)
 await assert.rejects(old.signal(before,'phone',answer),/rejected/)
 await assert.rejects(old.poll('register'),/rejected/)
 assert.equal((await next.poll('lookup')).online,false)
 assert.equal((await otherPair.poll('lookup')).online,true)
 await next.poll('register')
 assert.ok((await next.poll('dial')).session!==before.session)
})
