import test from 'node:test'
import assert from 'node:assert/strict'
import {generateKeyPairSync,randomBytes,sign} from 'node:crypto'
import {enrollment,enrollInput,enrollMessage,ENROLL_DOMAIN,ENROLL_TTL_MS} from '../direct/enrollment.js'
import {PROTOCOL,signingInput} from '../direct/signed-session.js'
import {presence} from '../direct/presence.js'

// Synthetic in-memory checks for route enrollment. Ephemeral software keys and
// an injected clock only: no HTTP, no network, no real credentials. Routes,
// challenges, keys and signatures are never printed, not even in a failure
// message: every assertion on them compares booleans.

function key(){
 const {publicKey,privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'})
 return {raw:publicKey.export({format:'der',type:'spki'}).subarray(-65),privateKey}
}
const mac=key(),phone=key(),other=key(),third=key()
const keys={macKey:mac.raw,phoneKey:phone.raw}
const otherKeys={macKey:mac.raw,phoneKey:other.raw}

function setup(){
 let time=1000
 const calls={bind:[],revoke:[]}
 const control={bindError:null,bindRoute:null,bindExpect:undefined,revokeError:null,revokeResult:true}
 const server=enrollment({macKey:mac.raw,now:()=>time,
  bind:(phoneKey,previousRoute)=>{
   calls.bind.push({phoneKey:Buffer.from(phoneKey),previousRoute})
   if(control.bindError)throw Error('synthetic bind failure')
   // Stands in for the injected bind's own check that the route it replaces
   // is still the current one.
   if(control.bindExpect!==undefined&&control.bindExpect!==previousRoute)throw Error('route changed')
   return control.bindRoute??randomBytes(32).toString('hex')
  },
  revoke:route=>{
   calls.revoke.push(route)
   if(control.revokeError)throw Error('synthetic revoke failure')
   return control.revokeResult
  }})
 // The server hands out only the challenge and its deadline; the role is the
 // sender's own choice and is covered by the signature.
 function envelope({session,expiresAt},action,{signer=mac,role=signer===mac?'mac':'phone',pair=keys,body}={}){
  const data={protocol:PROTOCOL,role,session,expiresAt,message:body??enrollMessage(action)}
  return {...data,signature:sign('sha256',signingInput({...pair,...data}),signer.privateKey)}
 }
 return {server,calls,control,envelope,round:(device=phone)=>server.challenge(device.raw),at:value=>time=value}
}

function thrown(action){
 try{action()}catch(error){return error}
 throw Error('expected a failure')
}

function enrollBoth(t,ticket,device=phone,pair=keys){
 t.server.agree(t.envelope(ticket,'agree',{signer:mac,pair}))
 return t.server.agree(t.envelope(ticket,'agree',{signer:device,pair}))
}

test('bind runs once, only after both sides agree; both polls get the same route',()=>{
 const t=setup()
 const ticket=t.round()
 assert.ok(/^[0-9a-f]{64}$/.test(ticket.session),'64 lowercase hex')
 assert.equal(ticket.expiresAt,1000+ENROLL_TTL_MS)
 assert.deepEqual(t.server.agree(t.envelope(ticket,'agree',{signer:mac})),{agreed:true,complete:false})
 assert.equal(t.calls.bind.length,0)
 assert.equal(t.server.routeOf(phone.raw),null)
 assert.deepEqual(t.server.poll(t.envelope(ticket,'poll',{signer:mac})),{pending:true})
 assert.deepEqual(t.server.agree(t.envelope(ticket,'agree',{signer:phone})),{agreed:true,complete:true})
 assert.equal(t.calls.bind.length,1)
 assert.ok(t.calls.bind[0].phoneKey.equals(phone.raw))
 assert.equal(t.calls.bind[0].previousRoute,null)
 assert.equal(t.calls.revoke.length,0)
 const viaMac=t.server.poll(t.envelope(ticket,'poll',{signer:mac}))
 const viaPhone=t.server.poll(t.envelope(ticket,'poll',{signer:phone}))
 assert.ok(/^[0-9a-f]{64}$/.test(viaMac.route),'64 lowercase hex')
 assert.ok(viaMac.route===viaPhone.route,'both sides poll the same route')
 assert.ok(t.server.routeOf(phone.raw)===viaMac.route,'the enrolled route is the polled route')
 // A completed round stays readable for polling until its deadline.
 assert.deepEqual(t.server.stats(),{pairs:1,pending:0,completed:1})
 // The helper and the raw contract sign the same bytes for the same round.
 assert.ok(enrollInput({role:'phone',...keys,session:ticket.session,expiresAt:ticket.expiresAt,action:'agree'})
  .equals(signingInput({...keys,role:'phone',session:ticket.session,expiresAt:ticket.expiresAt,
   message:enrollMessage('agree')})))
})

test('a wrong signer, a foreign key or one side alone cannot bind, overwrite or take a phone offline',()=>{
 const t=setup()
 enrollBoth(t,t.round())
 const route=t.server.routeOf(phone.raw)
 const attack=t.round()
 assert.throws(()=>t.server.agree(t.envelope(attack,'agree',{signer:other})),{code:'bad-signature'})
 assert.throws(()=>t.server.agree(t.envelope(attack,'agree',{signer:third,role:'phone'})),{code:'bad-signature'})
 // A different paired phone signs a well-formed envelope for its own pair, not for this one.
 assert.throws(()=>t.server.agree(t.envelope(attack,'agree',{signer:other,role:'phone',pair:otherKeys})),
  {code:'bad-signature'})
 // A changed deadline is covered by the signature and does not match the round.
 assert.throws(()=>t.server.agree(t.envelope({...attack,expiresAt:attack.expiresAt+1},'agree',{signer:mac})),
  {code:'challenge-mismatch'})
 // A role the key does not hold fails verification.
 assert.throws(()=>t.server.agree(t.envelope(attack,'agree',{signer:mac,role:'phone'})),{code:'bad-signature'})
 // None of it consumed the round, bound anything or revoked anything.
 assert.equal(t.calls.bind.length,1)
 assert.equal(t.calls.revoke.length,0)
 assert.ok(t.server.routeOf(phone.raw)===route,'the attack did not overwrite the route')
 assert.equal(t.server.agree(t.envelope(attack,'agree',{signer:mac})).complete,false)
 assert.equal(t.calls.bind.length,1)
 assert.ok(t.server.routeOf(phone.raw)===route,'one side alone did not overwrite the route')
 assert.deepEqual(t.server.poll(t.envelope(attack,'poll',{signer:mac})),{pending:true})
 // A round for another phone cannot touch this phone's route either.
 const foreign=t.round(other)
 enrollBoth(t,foreign,other,otherKeys)
 assert.equal(t.calls.bind.length,2)
 assert.ok(t.server.routeOf(phone.raw)===route,'another phone did not touch this route')
 assert.equal(t.calls.revoke.length,0)
})

test('the challenge is one-time: replayed agreements and a replayed completion bind once',()=>{
 const t=setup()
 const ticket=t.round()
 const macEnvelope=t.envelope(ticket,'agree',{signer:mac})
 const phoneEnvelope=t.envelope(ticket,'agree',{signer:phone})
 t.server.agree(macEnvelope)
 assert.throws(()=>t.server.agree(macEnvelope),{code:'replay'})
 t.server.agree(phoneEnvelope)
 assert.throws(()=>t.server.agree(phoneEnvelope),{code:'replay'})
 assert.throws(()=>t.server.agree(macEnvelope),{code:'replay'})
 // A fresh signature for the completed round is still a second agreement.
 assert.throws(()=>t.server.agree(t.envelope(ticket,'agree',{signer:mac})),{code:'replay'})
 assert.equal(t.calls.bind.length,1)
 // A replayed poll only reads; it never binds again.
 t.server.poll(t.envelope(ticket,'poll',{signer:mac}))
 t.server.poll(t.envelope(ticket,'poll',{signer:phone}))
 assert.equal(t.calls.bind.length,1)
})

test('polling needs the poller own agreement and a completed round',()=>{
 const t=setup()
 const ticket=t.round()
 assert.throws(()=>t.server.poll(t.envelope(ticket,'poll',{signer:mac})),{code:'not-agreed'})
 t.server.agree(t.envelope(ticket,'agree',{signer:phone}))
 assert.throws(()=>t.server.poll(t.envelope(ticket,'poll',{signer:mac})),{code:'not-agreed'})
 assert.deepEqual(t.server.poll(t.envelope(ticket,'poll',{signer:phone})),{pending:true})
 // The two actions are not interchangeable.
 assert.throws(()=>t.server.poll(t.envelope(ticket,'agree',{signer:phone})),{code:'unknown-action'})
 assert.throws(()=>t.server.agree(t.envelope(ticket,'poll',{signer:mac})),{code:'unknown-action'})
 t.server.agree(t.envelope(ticket,'agree',{signer:mac}))
 assert.ok(/^[0-9a-f]{64}$/.test(t.server.poll(t.envelope(ticket,'poll',{signer:phone})).route),'64 lowercase hex')
 assert.equal(t.calls.bind.length,1)
})

test('15 second deadline, expiry boundary and clock rollback',()=>{
 const edge=setup()
 const ticket=edge.round()
 edge.server.agree(edge.envelope(ticket,'agree',{signer:mac}))
 edge.at(1000+ENROLL_TTL_MS-1)
 assert.equal(edge.server.agree(edge.envelope(ticket,'agree',{signer:phone})).complete,true)

 const late=setup()
 const stale=late.round()
 late.server.agree(late.envelope(stale,'agree',{signer:mac}))
 late.at(1000+ENROLL_TTL_MS)
 assert.throws(()=>late.server.agree(late.envelope(stale,'agree',{signer:phone})),{code:'expired'})
 assert.throws(()=>late.server.poll(late.envelope(stale,'poll',{signer:mac})),{code:'expired'})
 assert.equal(late.calls.bind.length,0)
 assert.equal(late.server.stats().pending,0)

 const far=setup()
 const wide=far.round()
 assert.throws(()=>far.server.agree(far.envelope({...wide,expiresAt:wide.expiresAt+1},'agree',{signer:mac})),
  {code:'challenge-mismatch'})
 assert.equal(far.server.agree(far.envelope(wide,'agree',{signer:mac})).complete,false)

 // A rollback drops pending rounds; an enrolled route stays.
 const back=setup()
 const done=back.round()
 enrollBoth(back,done)
 const route=back.server.routeOf(phone.raw)
 assert.ok(route!==null,'enrolled before the rollback')
 const open=back.round()
 back.server.agree(back.envelope(open,'agree',{signer:mac}))
 back.at(999)
 assert.throws(()=>back.server.challenge(phone.raw),{code:'clock-invalid'})
 assert.equal(back.server.stats().pending,0)
 assert.ok(back.server.routeOf(phone.raw)===route,'the rollback kept the enrolled route')
 assert.throws(()=>back.server.agree(back.envelope(open,'agree',{signer:phone})),{code:'clock-invalid'})
 back.at(1000)
 assert.throws(()=>back.server.agree(back.envelope(open,'agree',{signer:phone})),{code:'unknown-challenge'})
})

test('pending rounds and pairs are bounded; expired junk frees its slot',()=>{
 const t=setup()
 const first=t.round()
 for(let i=1;i<8;i++)t.round()
 assert.throws(()=>t.round(),{code:'too-many-challenges'})
 assert.equal(t.server.stats().pending,8)
 for(const device of [other,third,key()])for(let i=0;i<8;i++)t.round(device)
 assert.equal(t.server.stats().pending,32)
 assert.throws(()=>t.round(key()),{code:'too-many-challenges'})
 assert.equal(t.server.stats().pairs,4)
 // Nothing is enrolled and nothing is pending: the next request sweeps every
 // expired round and frees its slot.
 t.at(1000+ENROLL_TTL_MS)
 assert.throws(()=>t.server.agree(t.envelope(first,'agree',{signer:mac})),{code:'expired'})
 assert.deepEqual(t.server.stats(),{pairs:0,pending:0,completed:0})
 const again=t.round(third)
 assert.equal(again.expiresAt,1000+ENROLL_TTL_MS+ENROLL_TTL_MS)

 // Enrolled pairs keep their slot; a 65th pair is refused.
 const full=setup()
 const devices=[]
 for(let i=0;i<64;i++){
  const device=key()
  devices.push(device)
  const ticket=full.round(device)
  assert.equal(enrollBoth(full,ticket,device,{macKey:mac.raw,phoneKey:device.raw}).complete,true)
 }
 assert.deepEqual(full.server.stats(),{pairs:64,pending:0,completed:64})
 assert.throws(()=>full.round(key()),{code:'too-many-pairs'})
 // The refusal did not evict or disturb an enrolled phone.
 assert.ok(/^[0-9a-f]{64}$/.test(full.server.routeOf(devices[0].raw)),'64 lowercase hex')
 assert.equal(full.calls.revoke.length,0)
})

test('revoke discards the pair pending rounds, old signatures and route, and no other phone',()=>{
 const t=setup()
 const first=t.round()
 enrollBoth(t,first)
 const routeA=t.server.routeOf(phone.raw)
 const openA=t.round()
 const macOpenA=t.envelope(openA,'agree',{signer:mac})
 t.server.agree(macOpenA)
 const pollA=t.envelope(first,'poll',{signer:phone})

 const firstB=t.round(other)
 enrollBoth(t,firstB,other,otherKeys)
 const routeB=t.server.routeOf(other.raw)
 const openB=t.round(other)
 const macOpenB=t.envelope(openB,'agree',{signer:mac,pair:otherKeys})
 t.server.agree(macOpenB)

 assert.equal(t.server.revoke(phone.raw),true)
 assert.ok(t.calls.revoke.length===1&&t.calls.revoke[0]===routeA,'only the revoked pair route was revoked')
 assert.equal(t.server.routeOf(phone.raw),null)
 // Unconsumed challenges and every signature made for this pair are void.
 assert.throws(()=>t.server.agree(macOpenA),{code:'unknown-challenge'})
 assert.throws(()=>t.server.agree(t.envelope(openA,'agree',{signer:phone})),{code:'unknown-challenge'})
 assert.throws(()=>t.server.poll(t.envelope(openA,'poll',{signer:mac})),{code:'unknown-challenge'})
 assert.throws(()=>t.server.poll(pollA),{code:'unknown-challenge'})
 assert.equal(t.server.revoke(phone.raw),false)
 // The other phone keeps its route and its open round.
 assert.ok(t.server.routeOf(other.raw)===routeB,'the other phone keeps its route')
 assert.equal(t.server.agree(t.envelope(openB,'agree',{signer:other,pair:otherKeys})).complete,true)
 assert.equal(t.calls.bind.length,3)
 // The other phone's later round replaced its own route through bind; only the
 // revoked pair went through the injected revoke.
 assert.ok(t.calls.revoke.length===1&&t.calls.revoke[0]===routeA,'no foreign revocation')
 assert.ok(t.calls.bind[2].previousRoute===routeB,'the other phone bind was told which route it replaces')
 assert.ok(t.server.poll(t.envelope(openB,'poll',{signer:mac,pair:otherKeys})).route===t.server.routeOf(other.raw),
  'the other phone polls its new route')
 // The revoked pair can enroll again only through a new round.
 const fresh=t.round()
 assert.equal(enrollBoth(t,fresh).complete,true)
 assert.equal(t.calls.bind.length,4)
 assert.equal(t.calls.bind[3].previousRoute,null)
 assert.ok(t.server.routeOf(phone.raw)!==routeA&&t.server.routeOf(phone.raw)!==null,'a new route after re-enrollment')
})

test('a later round supersedes the earlier route and voids every other round of the pair',()=>{
 const t=setup()
 const first=t.round()
 enrollBoth(t,first)
 const route1=t.server.routeOf(phone.raw)
 const pollFirst=t.envelope(first,'poll',{signer:phone})
 const pending=t.round()
 const macPending=t.envelope(pending,'agree',{signer:mac})
 t.server.agree(macPending)
 const second=t.round()
 t.server.agree(t.envelope(second,'agree',{signer:phone}))
 assert.equal(t.server.agree(t.envelope(second,'agree',{signer:mac})).complete,true)
 const route2=t.server.routeOf(phone.raw)
 assert.ok(route2!==null&&route2!==route1,'a new route')
 assert.equal(t.calls.bind.length,2)
 // bind is the authority for the replacement and was told what it replaces;
 // enrollment never revokes an old route on its own.
 assert.ok(t.calls.bind[1].previousRoute===route1,'bind was told which route it replaces')
 assert.equal(t.calls.revoke.length,0)
 assert.ok(t.server.poll(t.envelope(second,'poll',{signer:mac})).route===route2,'mac polls the new route')
 assert.ok(t.server.poll(t.envelope(second,'poll',{signer:phone})).route===route2,'phone polls the new route')
 // The superseded route and the abandoned round are never handed out.
 assert.throws(()=>t.server.poll(pollFirst),{code:'unknown-challenge'})
 assert.throws(()=>t.server.agree(t.envelope(pending,'agree',{signer:phone})),{code:'unknown-challenge'})
 assert.deepEqual(t.server.stats(),{pairs:1,pending:0,completed:1})
})

test('the enrollment domain is not interchangeable with presence or descriptions',()=>{
 const t=setup()
 const ticket=t.round()
 const signed=(body,signer=mac)=>{
  const data={protocol:PROTOCOL,role:'mac',session:ticket.session,expiresAt:ticket.expiresAt,message:body}
  return {...data,signature:sign('sha256',signingInput({...keys,...data}),signer.privateKey)}
 }
 for(const body of ['vcdirect-presence/1/agree','vcdirect-enroll/1/agree\0','vcdirect-enroll/1/agree ',
   JSON.stringify({sdp:'v=0\r\n',seq:1,session:ticket.session,type:'description'}),'vcdirect-enroll/1/agree'.toUpperCase()]){
  assert.throws(()=>t.server.agree(signed(Buffer.from(body))),{code:'unknown-action'})
 }
 // The transport protocol is covered by the signature; a foreign one is refused.
 const foreign={protocol:ENROLL_DOMAIN,role:'mac',session:ticket.session,expiresAt:ticket.expiresAt,
  message:enrollMessage('agree')}
 assert.throws(()=>t.server.agree({...foreign,signature:sign('sha256',signingInput({...keys,...foreign}),mac.privateKey)}),
  {code:'unsupported-protocol'})
 // The other direction: an enrollment envelope never satisfies presence.
 const p=presence({...keys,now:()=>1000})
 const challenge=p.challenge('register')
 const data={protocol:PROTOCOL,role:'mac',session:challenge.session,expiresAt:challenge.expiresAt,
  message:enrollMessage('agree')}
 assert.throws(()=>p.receive({...data,signature:sign('sha256',signingInput({...keys,...data}),mac.privateKey)}),
  {code:'challenge-mismatch'})
 // None of the foreign requests consumed the round.
 assert.equal(t.server.agree(t.envelope(ticket,'agree',{signer:mac})).complete,false)
 assert.deepEqual(t.server.stats(),{pairs:1,pending:1,completed:0})
})

test('a failed bind or a malformed route consumes the round and keeps the existing route',()=>{
 const t=setup()
 enrollBoth(t,t.round())
 const route=t.server.routeOf(phone.raw)
 const second=t.round()
 t.server.agree(t.envelope(second,'agree',{signer:mac}))
 t.control.bindError=Error('synthetic bind failure')
 assert.throws(()=>t.server.agree(t.envelope(second,'agree',{signer:phone})),{code:'bind-failed'})
 assert.ok(t.server.routeOf(phone.raw)===route,'a failed bind keeps the existing route')
 assert.ok(t.calls.bind[1].previousRoute===route,'the failed bind was told which route it would replace')
 assert.equal(t.calls.revoke.length,0)
 assert.throws(()=>t.server.poll(t.envelope(second,'poll',{signer:mac})),{code:'unknown-challenge'})
 t.control.bindError=null
 t.control.bindRoute='not-a-route'
 const third=t.round()
 t.server.agree(t.envelope(third,'agree',{signer:phone}))
 assert.throws(()=>t.server.agree(t.envelope(third,'agree',{signer:mac})),{code:'bind-failed'})
 assert.ok(t.server.routeOf(phone.raw)===route,'a malformed route keeps the existing route')
 assert.ok(t.calls.bind[2].previousRoute===route,'the malformed bind was told which route it would replace')
 assert.equal(t.calls.bind.length,3)
 // Only the first, completed round is still readable.
 assert.deepEqual(t.server.stats(),{pairs:1,pending:0,completed:1})
 // A later honest round still works.
 t.control.bindRoute=null
 const fourth=t.round()
 assert.equal(enrollBoth(t,fourth).complete,true)
 assert.ok(t.server.routeOf(phone.raw)!==route,'a new route after the failed rounds')
})

test('a failed injected revoke voids the challenges, keeps the registration for a retry and never reports success',()=>{
 for(const mode of ['throws','false']){
  const t=setup()
  const ticket=t.round()
  enrollBoth(t,ticket)
  const route=t.server.routeOf(phone.raw)
  const open=t.round()
  const macOpen=t.envelope(open,'agree',{signer:mac})
  t.server.agree(macOpen)
  const pollDone=t.envelope(ticket,'poll',{signer:phone})
  if(mode==='throws')t.control.revokeError=Error('synthetic revoke failure')
  else t.control.revokeResult=false
  assert.throws(()=>t.server.revoke(phone.raw),{code:'revoke-failed'})
  assert.ok(t.server.routeOf(phone.raw)===route,mode+': a failed revoke keeps the registration')
  // Every challenge and the completed poll of the pair are void all the same.
  assert.throws(()=>t.server.agree(macOpen),{code:'unknown-challenge'})
  assert.throws(()=>t.server.agree(t.envelope(open,'agree',{signer:phone})),{code:'unknown-challenge'})
  assert.throws(()=>t.server.poll(pollDone),{code:'unknown-challenge'})
  assert.deepEqual(t.server.stats(),{pairs:1,pending:0,completed:0})
  // The owner may retry; success is only reported once the injected revoke succeeds.
  t.control.revokeError=null
  t.control.revokeResult=true
  assert.equal(t.server.revoke(phone.raw),true)
  assert.equal(t.server.routeOf(phone.raw),null)
  assert.equal(t.server.revoke(phone.raw),false)
  assert.equal(t.calls.revoke.length,2)
 }
 // Any other return value counts as success.
 const silent=setup()
 enrollBoth(silent,silent.round())
 silent.control.revokeResult=undefined
 assert.equal(silent.server.revoke(phone.raw),true)
 assert.equal(silent.server.routeOf(phone.raw),null)
})

test('owner revocation does not depend on the clock',()=>{
 const t=setup()
 const ticket=t.round()
 enrollBoth(t,ticket)
 const route=t.server.routeOf(phone.raw)
 const open=t.round()
 const macOpen=t.envelope(open,'agree',{signer:mac})
 t.server.agree(macOpen)
 // A rollback stops every request but the owner's revocation.
 t.at(999)
 assert.throws(()=>t.server.challenge(phone.raw),{code:'clock-invalid'})
 assert.throws(()=>t.server.agree(t.envelope(open,'agree',{signer:phone})),{code:'clock-invalid'})
 assert.throws(()=>t.server.poll(t.envelope(ticket,'poll',{signer:mac})),{code:'clock-invalid'})
 assert.equal(t.server.revoke(phone.raw),true)
 assert.equal(t.server.routeOf(phone.raw),null)
 assert.ok(t.calls.revoke.length===1&&t.calls.revoke[0]===route,'the enrolled route was revoked during the rollback')
 assert.equal(t.server.stats().pending,0)
 // A clock value that is not a safe integer does not block it either.
 const broken=setup()
 enrollBoth(broken,broken.round())
 broken.at(1.5)
 assert.throws(()=>broken.server.challenge(phone.raw),{code:'clock-invalid'})
 assert.equal(broken.server.revoke(phone.raw),true)
 assert.equal(broken.server.routeOf(phone.raw),null)
})

test('bind must replace the route it was told; a changed route fails the round',()=>{
 const t=setup()
 enrollBoth(t,t.round())
 const route=t.server.routeOf(phone.raw)
 // The injected bind confirms the route it replaces is still the current one.
 t.control.bindExpect=route
 const second=t.round()
 assert.equal(enrollBoth(t,second).complete,true)
 const route2=t.server.routeOf(phone.raw)
 assert.ok(route2!==null&&route2!==route,'replaced route')
 // A third round whose bind no longer sees the route it was told fails and
 // leaves the current route in place.
 t.control.bindExpect=route
 const third=t.round()
 assert.throws(()=>enrollBoth(t,third),{code:'bind-failed'})
 assert.ok(t.server.routeOf(phone.raw)===route2,'the current route survives a refused replacement')
 assert.equal(t.calls.revoke.length,0)
 assert.throws(()=>t.server.poll(t.envelope(third,'poll',{signer:mac})),{code:'unknown-challenge'})
})

test('invalid input is refused with fixed errors that carry no input',()=>{
 const t=setup()
 const ticket=t.round()
 enrollBoth(t,ticket)
 const route=t.server.routeOf(phone.raw)
 assert.equal(t.server.revoke(phone.raw),true)

 assert.throws(()=>enrollment({macKey:Buffer.alloc(64),bind(){},revoke(){}}),{code:'invalid-config'})
 assert.throws(()=>enrollment({macKey:mac.raw}),{code:'invalid-config'})
 assert.throws(()=>enrollment({macKey:mac.raw,bind(){},revoke(){},now:1}),{code:'invalid-config'})
 assert.throws(()=>enrollMessage('register'),{code:'unknown-action'})
 assert.throws(()=>enrollMessage('agree\0'),{code:'unknown-action'})
 assert.throws(()=>t.server.challenge(Buffer.alloc(65)),{code:'invalid-key'})
 assert.throws(()=>t.server.challenge(phone.raw.subarray(0,64)),{code:'invalid-key'})
 assert.throws(()=>t.server.challenge(mac.raw),{code:'invalid-key'})
 assert.throws(()=>t.server.challenge(Buffer.concat([Buffer.from([4]),randomBytes(64)])),{code:'invalid-key'})
 assert.throws(()=>t.server.routeOf('x'),{code:'invalid-key'})
 assert.throws(()=>t.server.revoke('x'),{code:'invalid-key'})
 assert.throws(()=>t.server.agree(null),{code:'invalid-envelope'})
 assert.throws(()=>t.server.agree({}),{code:'invalid-envelope'})
 assert.throws(()=>t.server.agree({session:1}),{code:'invalid-envelope'})
 assert.throws(()=>t.server.agree({session:'x'}),{code:'unknown-challenge'})
 assert.throws(()=>t.server.poll({session:1}),{code:'invalid-envelope'})
 assert.throws(()=>t.server.poll({session:ticket.session}),{code:'unknown-challenge'})
 const extra={...t.envelope(t.round(),'agree',{signer:mac}),extra:1}
 assert.throws(()=>t.server.agree(extra),{code:'invalid-envelope'})
 assert.throws(()=>t.server.agree({...extra,extra:undefined}),{code:'invalid-envelope'})

 // Fixed text: the code only, never a route, a challenge, a key or a signature.
 const errors=[thrown(()=>t.server.agree({session:'x'})),thrown(()=>t.server.challenge(mac.raw)),
  thrown(()=>t.server.challenge(Buffer.alloc(65))),thrown(()=>t.server.agree(t.envelope(t.round(),'agree',{signer:other}))),
  thrown(()=>t.server.revoke('x')),thrown(()=>enrollMessage('register'))]
 for(const error of errors){
  assert.equal(typeof error.code,'string')
  assert.match(error.message,/^(enrollment|signed-session): [a-z-]+$/)
  assert.ok(!error.message.includes(route)&&!error.message.includes(ticket.session))
 }
})
