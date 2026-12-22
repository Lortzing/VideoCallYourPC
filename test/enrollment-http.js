import test from 'node:test'
import assert from 'node:assert/strict'
import {generateKeyPairSync,randomBytes,sign} from 'node:crypto'
import {mkdtempSync,rmSync,writeFileSync} from 'node:fs'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import {spawn} from 'node:child_process'
import {once} from 'node:events'
import {listenLocal} from '../direct/rendezvous.js'
import {PROTOCOL,signingInput} from '../direct/signed-session.js'
import {enrollMessage,ENROLL_TTL_MS} from '../direct/enrollment.js'
import {client} from './rendezvous-client.js'

test('only the Mac can retire its exact live registration, with short expiry and no replay',async t=>{
 const {server}=await setup(t)
 const op='retire-route'
 const signDrop=(session,options={},expiresAt=46000)=>({op,packet:packet({session,expiresAt},'retire',
  {pair:pairOf(phone),body:Buffer.from('vcdirect-retire/1'),...options})})
 const first=(await enroll(server)).macPoll.body.route
 const otherRoute=(await enroll(server,other)).macPoll.body.route
 const old=signDrop(first)
 const next=(await enroll(server)).macPoll.body.route
 refused(await post(server.url,old))
 for(const bad of [signDrop(next,{signer:phone}),signDrop(next,{pair:pairOf(other)}),
  signDrop(next,{body:Buffer.from('vcdirect-presence/1/offline')}),
  signDrop(next,{},1000), signDrop(next,{},61001),{...signDrop(next),extra:true}])
  refused(await post(server.url,bad))
 const p=legacy(server.url,next)
 assert.equal((await p.presence('register')).online,true)
 const valid=signDrop(next)
 assert.deepEqual(await post(server.url,valid),{status:200,body:{retired:true}})
 refused(await post(server.url,valid))
 await assert.rejects(p.presence('lookup'),/rejected/)
 assert.equal((await legacy(server.url,otherRoute,other).presence('register')).online,true)
})

// IPv4 loopback checks for the enroll-only rendezvous mode. The server listens
// on 127.0.0.1 with an injected clock and ephemeral software keys: no external
// network, no real device, no real credentials. Routes, challenges, keys and
// signatures are never printed, not even in a failure message.

function key(){
 const {publicKey,privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'})
 return {raw:publicKey.export({format:'der',type:'spki'}).subarray(-65),privateKey}
}
const mac=key(),phone=key(),other=key(),third=key()
const HEX64=/^[0-9a-f]{64}$/
const REJECTED=/^(rejected|too-many-challenges|too-many-pairs)$/

async function post(url,body,headers={'Content-Type':'application/json'}){
 const response=await fetch(url,{method:'POST',redirect:'error',headers,
  body:typeof body==='string'?body:JSON.stringify(body)})
 return {status:response.status,body:await response.json()}
}

function packet(ticket,action,{signer=mac,role=signer===mac?'mac':'phone',pair,body,protocol=PROTOCOL}={}){
 const data={protocol,role,session:ticket.session,expiresAt:ticket.expiresAt,message:body??enrollMessage(action)}
 const signature=sign('sha256',signingInput({...pair,...data}),signer.privateKey)
 return {...data,signature:signature.toString('base64'),message:data.message.toString('base64')}
}

const pairOf=device=>({macKey:mac.raw,phoneKey:device.raw})

async function challenge(server,device=phone){
 return post(server.url,{op:'enroll-challenge',phoneKey:device.raw.toString('base64')})
}

// One full round: the challenge is shared out of band, then both sides agree
// and poll with their own signatures.
async function enroll(server,device=phone){
 const pair=pairOf(device)
 const ticket=(await challenge(server,device)).body
 const macAgree=await post(server.url,{op:'enroll-agree',packet:packet(ticket,'agree',{signer:mac,pair})})
 const phoneAgree=await post(server.url,{op:'enroll-agree',packet:packet(ticket,'agree',{signer:device,pair})})
 const macPoll=await post(server.url,{op:'enroll-poll',packet:packet(ticket,'poll',{signer:mac,pair})})
 const phonePoll=await post(server.url,{op:'enroll-poll',packet:packet(ticket,'poll',{signer:device,pair})})
 return {ticket,macAgree,phoneAgree,macPoll,phonePoll}
}

// The unchanged /v1 presence and dial surface, driven with the paired keys.
function legacy(url,route,device=phone){
 const c=client(url,route)
 const send=(action,ticket,message,who=ticket.role==='mac'?mac:device)=>
  c.deliver(action,ticket,message,sign('sha256',signingInput({...ticket,message,...pairOf(device)}),who.privateKey))
 return {challenge:operation=>c.challenge(operation),send,
  presence:async operation=>send('presence',await c.challenge(operation),Buffer.from('vcdirect-presence/1/'+operation))}
}

async function setup(t,enrollOnly=true){
 let time=1000
 const server=await listenLocal({macKey:mac.raw,now:()=>time,enrollOnly})
 t.after(()=>server.close())
 return {server,at:value=>time=value,advance:ms=>time+=ms}
}

function refused(result){
 assert.equal(result.status,400)
 assert.match(result.body.error,REJECTED)
}

test('a new service process accepts the existing pair but has no call or lease',async t=>{
 const directory=mkdtempSync(join(tmpdir(),'vc-process-'))
 let child,exit
 async function launch(){
  child=spawn(process.execPath,['test/rtc-service.js','--enroll','--registry',directory],
   {stdio:['pipe','pipe','ignore']})
  exit=once(child,'exit')
  child.stdin.write(mac.raw)
  let line=''
  for await(const chunk of child.stdout){
   line+=chunk.toString('ascii')
   if(line.includes('\n')||line.length>64)break
  }
  assert.ok(/^http:\/\/127\.0\.0\.1:\d{1,5}\/v1\n$/.test(line),'local bootstrap')
  return {url:line.trim()}
 }
 async function shutdown(){
  if(!child)return
  child.stdin.end()
  const [code]=await exit
  child=null
  assert.ok(code===0,'service process stopped cleanly')
 }
 t.after(async()=>{
  try{await shutdown()}finally{rmSync(directory,{recursive:true,force:true})}
 })
 const first=await launch()
 const registration=await enroll(first)
 const id=registration.macPoll.body.route
 assert.ok(HEX64.test(id))
 const old=legacy(first.url,id)
 await old.presence('register')
 await old.presence('dial')
 await shutdown()
 const next=await launch()
 const client=legacy(next.url,id)
 const state=await client.presence('lookup')
 assert.ok(!state.online&&state.call===null)
 await client.presence('register')
 assert.ok((await client.presence('dial')).session)
})

test('restart restores only completed registrations and requires fresh presence',async t=>{
 const routeDirectory=mkdtempSync(join(tmpdir(),'vc-registration-'))
 const options={routeDirectory,macKey:mac.raw,enrollOnly:true,now:()=>1000}
 let server
 t.after(async()=>{
  await server?.close()
  rmSync(routeDirectory,{recursive:true,force:true})
 })
 await assert.rejects(listenLocal({...options,enrollOnly:false}),/rejected/)
 await assert.rejects(listenLocal({...options,macKey:Buffer.alloc(65)}),/invalid-config/)
 server=await listenLocal(options)
 await assert.rejects(listenLocal(options),/registration-store/)
 const first=await enroll(server),second=await enroll(server,other)
 const id=first.macPoll.body.route,otherId=second.macPoll.body.route
 const old=legacy(server.url,id)
 await old.presence('register')
 await old.presence('dial')
 const pending=await old.challenge('register')
 const ticket=(await challenge(server,third)).body
 const one=await post(server.url,{op:'enroll-agree',packet:packet(ticket,'agree',{pair:pairOf(third)})})
 assert.ok(one.body.agreed&&!one.body.complete)
 await server.close()
 await assert.rejects(listenLocal({...options,macKey:other.raw}),/registration-store/)
 server=await listenLocal(options)
 const restored=legacy(server.url,id)
 refused(await post(server.url,{op:'enroll-agree',
  packet:packet(ticket,'agree',{pair:pairOf(third),signer:third})}))
 refused(await post(server.url,{op:'enroll-poll',
  packet:packet(first.ticket,'poll',{pair:pairOf(phone)})}))
 await assert.rejects(restored.send('presence',pending,Buffer.from('vcdirect-presence/1/register')),/rejected/)
 const snapshot=await restored.presence('lookup')
 assert.ok(!snapshot.online&&snapshot.call===null)
 await assert.rejects(restored.presence('dial'),/offline/)
 await restored.presence('register')
 assert.ok((await restored.presence('dial')).session)
 const replacement=(await enroll(server)).macPoll.body.route
 assert.ok(HEX64.test(replacement)&&replacement!==id)
 await assert.rejects(restored.presence('lookup'),/rejected/)
 await server.close()
 server=await listenLocal(options)
 await assert.rejects(legacy(server.url,id).presence('lookup'),/rejected/)
 assert.ok(!(await legacy(server.url,replacement).presence('lookup')).online)
 assert.ok(server.revokePhone(phone.raw))
 await server.close()
 server=await listenLocal(options)
 await assert.rejects(legacy(server.url,replacement).presence('lookup'),/rejected/)
 assert.ok(!(await legacy(server.url,otherId,other).presence('lookup')).online)
 await server.close()
 writeFileSync(join(routeDirectory,'registrations.sqlite'),'invalid')
 await assert.rejects(listenLocal(options),/registration-store/)
})

test('enroll-only mode hides the owner bind and gives both sides the same working route',async t=>{
 const {server}=await setup(t)
 assert.ok(server.url.startsWith('http://127.0.0.1:'),'IPv4 loopback only')
 assert.equal(server.bind,undefined)
 assert.equal(server.replace,undefined)
 assert.equal(server.revoke,undefined)
 assert.equal(typeof server.revokePhone,'function')
 // No route exists before enrollment, whatever id a caller guesses.
 await assert.rejects(legacy(server.url,'a'.repeat(64)).presence('lookup'),/rejected/)

 const pair=pairOf(phone)
 const ticket=(await challenge(server)).body
 assert.ok(HEX64.test(ticket.session),'challenge is 64 lowercase hex')
 assert.equal(ticket.expiresAt,1000+ENROLL_TTL_MS)
 const macAgree=await post(server.url,{op:'enroll-agree',packet:packet(ticket,'agree',{signer:mac,pair})})
 assert.deepEqual(macAgree,{status:200,body:{agreed:true,complete:false}})
 // The phone cannot poll before it has agreed; the Mac sees the round pending.
 refused(await post(server.url,{op:'enroll-poll',packet:packet(ticket,'poll',{signer:phone,pair})}))
 assert.deepEqual(await post(server.url,{op:'enroll-poll',packet:packet(ticket,'poll',{signer:mac,pair})}),
  {status:200,body:{pending:true}})
 const phoneAgree=await post(server.url,{op:'enroll-agree',packet:packet(ticket,'agree',{signer:phone,pair})})
 assert.deepEqual(phoneAgree,{status:200,body:{agreed:true,complete:true}})
 const macPoll=await post(server.url,{op:'enroll-poll',packet:packet(ticket,'poll',{signer:mac,pair})})
 const phonePoll=await post(server.url,{op:'enroll-poll',packet:packet(ticket,'poll',{signer:phone,pair})})
 assert.equal(macPoll.status,200)
 assert.ok(HEX64.test(macPoll.body.route),'route is 64 lowercase hex')
 assert.ok(macPoll.body.route===phonePoll.body.route,'both sides poll the same route')
 // A replayed agreement changes nothing.
 refused(await post(server.url,{op:'enroll-agree',packet:packet(ticket,'agree',{signer:phone,pair})}))

 // With the route, the old /v1 surface works as before.
 const p=legacy(server.url,macPoll.body.route)
 assert.equal((await p.presence('lookup')).online,false)
 assert.equal((await p.presence('register')).online,true)
 assert.equal((await p.presence('lookup')).online,true)
 const call=await p.presence('dial')
 assert.ok(HEX64.test(call.session)&&call.expiresAt===31000,'dial returns a fresh session')
 assert.ok((await p.presence('register')).call.session===call.session,'the Mac sees the pending call')
})

test('a later round replaces the route atomically and the old route stops working',async t=>{
 const {server}=await setup(t)
 const first=await enroll(server)
 assert.equal(first.phoneAgree.body.complete,true)
 const route1=first.macPoll.body.route
 assert.equal((await legacy(server.url,route1).presence('register')).online,true)
 // A second phone is enrolled too and must not be disturbed.
 const second=await enroll(server,other)
 const routeOther=second.macPoll.body.route

 const again=await enroll(server)
 const route2=again.macPoll.body.route
 assert.ok(route2!==route1,'a new route')
 assert.ok(again.macPoll.body.route===again.phonePoll.body.route,'both sides poll the new route')
 // The replaced route is gone at once and the superseded round hands out nothing.
 await assert.rejects(legacy(server.url,route1).presence('lookup'),/rejected/)
 refused(await post(server.url,{op:'enroll-poll',packet:packet(first.ticket,'poll',{signer:mac,pair:pairOf(phone)})}))
 assert.equal((await legacy(server.url,route2).presence('register')).online,true)
 // The other phone keeps its own route.
 assert.equal((await legacy(server.url,routeOther,other).presence('register')).online,true)
 // A third round started before the replacement was left behind: it is void.
 const stale=(await challenge(server)).body
 await post(server.url,{op:'enroll-agree',packet:packet(stale,'agree',{signer:mac,pair:pairOf(phone)})})
 await enroll(server)
 refused(await post(server.url,{op:'enroll-agree',packet:packet(stale,'agree',{signer:phone,pair:pairOf(phone)})}))
})

test('revokePhone discards only that phone; its challenges and polls are void; unknown phones return false',async t=>{
 const {server}=await setup(t)
 const a=await enroll(server)
 const routeA=a.macPoll.body.route
 const b=await enroll(server,other)
 const routeB=b.macPoll.body.route
 // An open round for the phone that will be revoked, plus a live Mac lease on its route.
 const open=(await challenge(server)).body
 const macOpen=packet(open,'agree',{signer:mac,pair:pairOf(phone)})
 assert.equal((await post(server.url,{op:'enroll-agree',packet:macOpen})).status,200)
 const p=legacy(server.url,routeA)
 assert.equal((await p.presence('register')).online,true)

 assert.equal(server.revokePhone(phone.raw),true)
 await assert.rejects(p.presence('lookup'),/rejected/)
 // Every signature made for the revoked pair is void.
 refused(await post(server.url,{op:'enroll-agree',packet:macOpen}))
 refused(await post(server.url,{op:'enroll-agree',packet:packet(open,'agree',{signer:phone,pair:pairOf(phone)})}))
 refused(await post(server.url,{op:'enroll-poll',packet:packet(a.ticket,'poll',{signer:phone,pair:pairOf(phone)})}))
 // The other phone is untouched.
 assert.equal((await legacy(server.url,routeB,other).presence('register')).online,true)
 assert.equal(server.revokePhone(phone.raw),false)
 assert.equal(server.revokePhone(third.raw),false)
 assert.throws(()=>server.revokePhone('x'),{code:'invalid-key'})
 // The revoked phone can come back only through a new round.
 const fresh=await enroll(server)
 assert.ok(fresh.macPoll.body.route!==routeA,'a new route after revocation')
 assert.equal((await legacy(server.url,fresh.macPoll.body.route).presence('register')).online,true)
})

test('cross-mode: the owner mode refuses enrollment and the enroll-only mode refuses owner calls',async t=>{
 const owner=await setup(t,false)
 const {server}=owner
 assert.equal(typeof server.bind,'function')
 assert.equal(typeof server.replace,'function')
 assert.equal(typeof server.revoke,'function')
 assert.equal(server.revokePhone,undefined)
 // The owner mode never answers an enrollment request.
 refused(await challenge(server))
 const ticket={session:'b'.repeat(64),expiresAt:1000+ENROLL_TTL_MS}
 refused(await post(server.url,{op:'enroll-agree',packet:packet(ticket,'agree',{signer:mac,pair:pairOf(phone)})}))
 refused(await post(server.url,{op:'enroll-poll',packet:packet(ticket,'poll',{signer:mac,pair:pairOf(phone)})}))
 // Its own pipe still works.
 const id=server.bind(phone.raw)
 assert.equal((await legacy(server.url,id).presence('register')).online,true)

 const enrolled=await setup(t)
 const e=enrolled.server
 // Owner calls do not exist here.
 assert.throws(()=>e.bind(phone.raw),TypeError)
 assert.throws(()=>e.replace('a'.repeat(64),phone.raw),TypeError)
 assert.throws(()=>e.revoke('a'.repeat(64)),TypeError)
 // Legacy requests without a route, or with an enrollment field mixed in, are refused.
 await assert.rejects(legacy(e.url,'a'.repeat(64)).presence('lookup'),/rejected/)
 await assert.rejects(client(e.url,'a'.repeat(64)).challenge('lookup'),/rejected/)
 const done=await enroll(e)
 refused(await post(e.url,{op:'enroll-challenge',phoneKey:phone.raw.toString('base64'),id:done.macPoll.body.route}))
 refused(await post(e.url,{op:'enroll-poll',packet:packet(done.ticket,'poll',{signer:mac,pair:pairOf(phone)}),
  id:done.macPoll.body.route}))
 // A route from one mode is not a route in the other.
 await assert.rejects(legacy(e.url,id).presence('lookup'),/rejected/)
 await assert.rejects(legacy(server.url,done.macPoll.body.route).presence('lookup'),/rejected/)
 await assert.rejects(listenLocal({macKey:mac.raw,now:()=>1000,enrollOnly:'yes'}),/rejected/)
})

test('strict JSON, signatures, keys and deadlines fail closed without consuming the round',async t=>{
 const {server,advance}=await setup(t)
 const pair=pairOf(phone)
 const good=phone.raw.toString('base64')
 const ticket=(await challenge(server)).body
 const agree=packet(ticket,'agree',{signer:mac,pair})

 // enroll-challenge: exact fields, canonical standard base64, a real P-256 key.
 for(const body of [
  {op:'enroll-challenge',phoneKey:good,extra:1},
  {op:'enroll-challenge'},
  {op:'enroll-challenge',phoneKey:good,id:'a'.repeat(64)},
  {op:'enroll-challenge',phoneKey:phone.raw.toString('base64')+'\n'},
  {op:'enroll-challenge',phoneKey:phone.raw.toString('base64').replace(/=+$/,'')},
  {op:'enroll-challenge',phoneKey:phone.raw.toString('base64').replace(/\+/g,'-').replace(/\//g,'_')},
  {op:'enroll-challenge',phoneKey:Buffer.alloc(64).toString('base64')},
  {op:'enroll-challenge',phoneKey:Buffer.concat([Buffer.from([4]),randomBytes(64)]).toString('base64')},
  {op:'enroll-challenge',phoneKey:mac.raw.toString('base64')},
  {op:'enroll-challenge',phoneKey:5},
  {op:'enroll-status',phoneKey:good},
  'null','[]','7','{',
  '{"op":"enroll-challenge","op":"enroll-poll","phoneKey":"'+good+'"}',
  '{"op":"enroll-challenge","op":"enroll-challenge","phoneKey":"'+good+'"}',
  '{"op":"enroll-challenge","phoneKey":"'+good+'","phoneKey":"'+mac.raw.toString('base64')+'"}'
 ])refused(await post(server.url,body))

 // enroll-agree / enroll-poll: the existing six-field base64 envelope, nothing else.
 const tampered={...agree,expiresAt:ticket.expiresAt+1}
 const resigned=packet({...ticket,expiresAt:ticket.expiresAt+1},'agree',{signer:mac,pair})
 for(const body of [
  {op:'enroll-agree',packet:{...agree,extra:1}},
  {op:'enroll-agree',packet:{protocol:agree.protocol,session:agree.session,role:agree.role,
   expiresAt:agree.expiresAt,signature:agree.signature}},
  {op:'enroll-agree',packet:{...agree,signature:agree.signature+' '}},
  {op:'enroll-agree',packet:{...agree,message:agree.message+'\n'}},
  {op:'enroll-agree',packet:tampered},
  {op:'enroll-agree',packet:resigned},
  {op:'enroll-agree',packet:packet(ticket,'agree',{signer:other,pair})},
  {op:'enroll-agree',packet:packet(ticket,'agree',{signer:mac,pair,role:'phone'})},
  {op:'enroll-agree',packet:packet(ticket,'agree',{signer:mac,pair,body:Buffer.from('vcdirect-presence/1/register')})},
  {op:'enroll-agree',packet:packet(ticket,'agree',{signer:mac,pair,protocol:'vcdirect-enroll/1'})},
  {op:'enroll-agree',packet:packet({...ticket,session:'c'.repeat(64)},'agree',{signer:mac,pair})},
  {op:'enroll-agree',packet:'x'},
  {op:'enroll-agree',packet:agree,id:'a'.repeat(64)},
  {op:'enroll-agree'},
  {op:'enroll-poll',packet:agree},
  {op:'enroll-challenge',packet:agree},
  '{"op":"enroll-agree","op":"enroll-poll","packet":'+JSON.stringify(agree)+'}',
  '{"op":"enroll-agree","packet":'+JSON.stringify(agree)+',"op":"enroll-poll"}'
 ])refused(await post(server.url,body))

 // HTTP shape.
 const raw=JSON.stringify({op:'enroll-challenge',phoneKey:good})
 for(const call of [
  fetch(server.url,{method:'GET',redirect:'error'}),
  fetch(server.url,{method:'POST',redirect:'error',headers:{'Content-Type':'text/plain'},body:raw}),
  fetch(server.url,{method:'POST',redirect:'error',headers:{'Content-Type':'application/json',Origin:'http://127.0.0.1'},body:raw}),
  fetch(server.url+'x',{method:'POST',redirect:'error',headers:{'Content-Type':'application/json'},body:raw}),
  fetch(server.url,{method:'POST',redirect:'error',headers:{'Content-Type':'application/json',Origin:''},body:'x'.repeat(190000)})
 ]){
  const response=await call
  assert.equal(response.status,400)
  assert.match((await response.json()).error,REJECTED)
 }

 // None of it consumed the round: the honest agreement still completes it.
 assert.deepEqual(await post(server.url,{op:'enroll-agree',packet:agree}),{status:200,body:{agreed:true,complete:false}})
 assert.equal((await post(server.url,{op:'enroll-agree',packet:packet(ticket,'agree',{signer:phone,pair})})).body.complete,true)

 // The deadline is 15 seconds.
 const late=(await challenge(server)).body
 const lateAgree=packet(late,'agree',{signer:mac,pair})
 assert.equal((await post(server.url,{op:'enroll-agree',packet:lateAgree})).status,200)
 advance(ENROLL_TTL_MS)
 refused(await post(server.url,{op:'enroll-agree',packet:packet(late,'agree',{signer:phone,pair})}))
 refused(await post(server.url,{op:'enroll-poll',packet:packet(late,'poll',{signer:mac,pair})}))
 refused(await post(server.url,{op:'enroll-agree',packet:agree}))
})

test('anomalies: a clock rollback stops enrollment and signaling but never the owner revocation',async t=>{
 const {server,at}=await setup(t)
 const done=await enroll(server)
 const route=done.macPoll.body.route
 const open=(await challenge(server)).body
 const macOpen=packet(open,'agree',{signer:mac,pair:pairOf(phone)})
 assert.equal((await post(server.url,{op:'enroll-agree',packet:macOpen})).status,200)
 const p=legacy(server.url,route)
 assert.equal((await p.presence('register')).online,true)

 at(999)
 refused(await challenge(server))
 refused(await post(server.url,{op:'enroll-agree',packet:packet(open,'agree',{signer:phone,pair:pairOf(phone)})}))
 refused(await post(server.url,{op:'enroll-poll',packet:packet(done.ticket,'poll',{signer:mac,pair:pairOf(phone)})}))
 await assert.rejects(p.presence('lookup'),/rejected/)
 // The local owner still revokes.
 assert.equal(server.revokePhone(phone.raw),true)
 await assert.rejects(p.presence('lookup'),/rejected/)
 assert.equal(server.revokePhone(phone.raw),false)
 // Once time is sane again a new round works.
 at(1000)
 const fresh=await enroll(server)
 assert.equal((await legacy(server.url,fresh.macPoll.body.route).presence('register')).online,true)
})

test('concurrency: parallel challenges, agreements, phones and replacements stay consistent',async t=>{
 const {server}=await setup(t)
 const pair=pairOf(phone)
 // Eight parallel challenges for one phone are all served and distinct; the ninth is refused.
 const tickets=(await Promise.all(Array.from({length:8},()=>challenge(server)))).map(result=>result.body)
 assert.ok(tickets.every(ticket=>HEX64.test(ticket.session)&&ticket.expiresAt===1000+ENROLL_TTL_MS),'eight challenges')
 assert.equal(new Set(tickets.map(ticket=>ticket.session)).size,8,'distinct challenges')
 const ninth=await challenge(server)
 assert.equal(ninth.status,400)
 assert.equal(ninth.body.error,'too-many-challenges')

 // Four identical agreements from each side at once: one per role is accepted.
 const ticket=tickets[0]
 const results=await Promise.all([
  ...Array.from({length:4},()=>post(server.url,{op:'enroll-agree',packet:packet(ticket,'agree',{signer:mac,pair})})),
  ...Array.from({length:4},()=>post(server.url,{op:'enroll-agree',packet:packet(ticket,'agree',{signer:phone,pair})}))
 ])
 const accepted=results.filter(result=>result.status===200)
 assert.equal(accepted.length,2)
 assert.equal(accepted.filter(result=>result.body.complete).length,1,'exactly one completion')
 assert.ok(results.filter(result=>result.status===400).every(result=>REJECTED.test(result.body.error)),'fixed errors')
 const polls=await Promise.all(['mac','phone'].map(role=>post(server.url,
  {op:'enroll-poll',packet:packet(ticket,'poll',{signer:role==='mac'?mac:phone,pair})})))
 assert.ok(polls.every(result=>result.status===200)&&polls[0].body.route===polls[1].body.route,'one route')

 // Two phones enroll in parallel and both routes work.
 const [a,b]=await Promise.all([enroll(server,phone),enroll(server,other)])
 const online=await Promise.all([a,b].map(result=>legacy(server.url,result.macPoll.body.route,result===a?phone:other)
  .presence('register').then(reply=>reply.online)))
 assert.ok(online[0]===true&&online[1]===true,'both phones registered')

 // Two rounds for one phone complete in parallel: exactly one route survives.
 const [first,second]=await Promise.all([challenge(server),challenge(server)])
 const rounds=await Promise.all([
  post(server.url,{op:'enroll-agree',packet:packet(first.body,'agree',{signer:mac,pair})}),
  post(server.url,{op:'enroll-agree',packet:packet(first.body,'agree',{signer:phone,pair})}),
  post(server.url,{op:'enroll-agree',packet:packet(second.body,'agree',{signer:mac,pair})}),
  post(server.url,{op:'enroll-agree',packet:packet(second.body,'agree',{signer:phone,pair})})
 ])
 // The first round to complete voids the other rounds of that phone, so at
 // most one of them finishes; every answer is either a completion or a refusal.
 const completed=rounds.filter(result=>result.status===200&&result.body.complete)
 assert.ok(completed.length>=1&&completed.length<=2)
 assert.ok(rounds.every(result=>result.status===400?REJECTED.test(result.body.error):result.status===200),'fixed errors')
 const fetched=await Promise.all([first,second].map(round=>post(server.url,
  {op:'enroll-poll',packet:packet(round.body,'poll',{signer:phone,pair})})))
 const routes=fetched.filter(result=>result.status===200).map(result=>result.body.route)
 assert.ok(routes.length>=1&&routes.length<=2)
 // A live route answers a lookup (offline until the Mac registers); a replaced one is refused.
 const alive=await Promise.all(routes.map(route=>legacy(server.url,route).presence('lookup')
  .then(()=>true).catch(()=>false)))
 assert.equal(alive.filter(Boolean).length,1,'exactly one of the two routes is alive')
 // The route of the phone that did not take part in the race still answers.
 await legacy(server.url,b.macPoll.body.route,other).presence('lookup')
})
