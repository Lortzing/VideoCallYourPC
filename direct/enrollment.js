import {createHash,randomBytes} from 'node:crypto'
import {pairedVerifier,signingInput} from './signed-session.js'

// In-memory route enrollment for one Mac. It replaces the owner-only
// listenLocal.bind test pipe: a route exists only after the Mac and the phone
// have each signed their agreement to this exact round, and the injected
// bind(phoneKey) is then called exactly once. Nothing is persisted, no HTTP
// is served and no network is touched.
//
// Independent domain. The signed message is the exact ASCII bytes
//   vcdirect-enroll/1/agree   or   vcdirect-enroll/1/poll
// The envelope itself uses the shared vcdirect/1 transport from
// signed-session.js, so an envelope is only an enrollment envelope when its
// message is one of those two byte strings. Presence messages
// (vcdirect-presence/1/...) and description JSON never match, and an
// enrollment message never satisfies presence or a description check.
//
// What a signature covers (signingInput from signed-session.js):
//   protocol, role, sha256(macKey), sha256(phoneKey), session, expiresAt, message
// so an agreement is bound to both exact public keys, to this round's random
// challenge (session) and to that challenge's 15 second deadline.
//
// Flow:
//   const {session,expiresAt}=server.challenge(phoneKey)   // server: random one-time challenge
//   server.agree(macEnvelope)     -> {agreed:true,complete:false}   // bind not called
//   server.agree(phoneEnvelope)   -> {agreed:true,complete:true}    // bind(phoneKey) called once
//   server.poll(macEnvelope)      -> {route}                       // same route to both sides
//   server.poll(phoneEnvelope)    -> {route}
// Each side polls with its own signature over the poll message of the same
// round. A side that has not agreed cannot poll.
//
// Injected owner callbacks:
//   bind(phoneKey, previousRoute)
//                    returns the new random route id (64 lowercase hex).
//                    Called once per completed round, after both agreements.
//                    previousRoute is the route currently registered for this
//                    phone, or null when it has none. The callback must
//                    replace that route atomically and refuse when it is no
//                    longer the current one; enrollment never revokes an
//                    old route on its own.
//   revoke(routeId)  discards that route. Called when the owner revokes the
//                    pair. It failed when it throws or returns exactly false.
//
// Revoking a pair (server.revoke(phoneKey), owner only) discards every
// unconsumed challenge of that pair, every signature made for those rounds
// and the pair's registration, and touches no other phone. It never reads the
// clock, so a clock anomaly cannot keep a phone reachable. When the injected
// revoke fails, the challenges and completed polls of the pair are still
// void, the registration is kept and the owner may retry; success is only
// reported once the injected revoke has succeeded. An unauthenticated or
// single-sided request can never overwrite an enrolled route or take an
// enrolled phone offline: only a round signed by both exact keys completes.
//
// Bounds: at most 32 rounds still waiting for an agreement in total, 8 per
// pair, and 64 pairs. A completed round stays readable for polling until its
// deadline, at most one per pair. The replay record is the per-round agreement
// flag, so it is bounded by those rounds; rounds disappear when they are
// superseded, expire or are revoked. A pair that is not enrolled and holds no
// round is dropped, so challenge floods cannot pin pair slots.
//
// Every failure is a fixed error that never contains the input. Verification
// errors from signed-session.js (bad-signature, unsupported-protocol,
// invalid-envelope) are passed through unchanged.
export const ENROLL_DOMAIN='vcdirect-enroll/1'
export const ENROLL_TTL_MS=15000
const MAX_PENDING=32
const MAX_PENDING_PER_PAIR=8
const MAX_PAIRS=64
const ACTIONS=Object.freeze({agree:'agree',poll:'poll'})

function fail(code){
 const error=new Error('enrollment: '+code)
 error.code=code
 throw error
}

function isPlainObject(value){
 if(value===null||typeof value!=='object'||Array.isArray(value))return false
 const proto=Object.getPrototypeOf(value)
 return proto===Object.prototype||proto===null
}

function isKey(value){
 return value instanceof Uint8Array&&value.length===65&&value[0]===0x04
}

function isRouteId(value){
 return typeof value==='string'&&/^[0-9a-f]{64}$/.test(value)
}

function idOf(key){
 return createHash('sha256').update(key).digest('hex')
}

// The exact bytes a side signs for one action of the enrollment domain.
export function enrollMessage(action){
 if(typeof action!=='string'||!Object.hasOwn(ACTIONS,action))fail('unknown-action')
 return Buffer.from(ENROLL_DOMAIN+'/'+action,'utf8')
}

// The exact bytes to sign for a round. Same values the server checks, so the
// two sides cannot drift apart.
export function enrollInput({role,macKey,phoneKey,session,expiresAt,action}={}){
 return signingInput({role,macKey,phoneKey,session,expiresAt,message:enrollMessage(action)})
}

function actionOf(message){
 for(const action of Object.keys(ACTIONS))if(message.equals(enrollMessage(action)))return action
 return null
}

export function enrollment({macKey,bind,revoke,now=Date.now,restored=[]}={}){
 if(!isKey(macKey)||typeof bind!=='function'||typeof revoke!=='function'||typeof now!=='function'){
  fail('invalid-config')
 }
 const mac=Buffer.from(macKey)
 const pairs=new Map()
 let last=-1,pending=0

 // Only the local owner supplies previously committed bindings. Never
 // reconstruct challenges, agreements, pending polls or a presence lease.
 if(!Array.isArray(restored)||restored.length>MAX_PAIRS)fail('invalid-config')
 const seen=new Set()
 for(const row of restored){
  const {phone,id}=pairKey(row.phone)
  if(pairs.has(id)||!isRouteId(row.route)||seen.has(row.route))fail('invalid-config')
  pairedVerifier({macKey:mac,phoneKey:phone})
  seen.add(row.route)
  pairs.set(id,{phone,route:row.route,rounds:new Map(),done:null})
 }

 // Time must be a safe, non-decreasing integer. A rollback drops every
 // pending round; enrolled routes stay.
 function tick(){
  const time=now()
  if(!Number.isSafeInteger(time)||time<0||time<last||time>Number.MAX_SAFE_INTEGER-ENROLL_TTL_MS){
   for(const pair of pairs.values()){
    pending-=pair.rounds.size
    pair.rounds.clear()
   }
   fail('clock-invalid')
  }
  last=time
  for(const [id,pair] of pairs){
   for(const [session,round] of pair.rounds){
    if(round.expiresAt<=time){
     pair.rounds.delete(session)
     pending--
    }
   }
   if(pair.done&&pair.done.expiresAt<=time)pair.done=null
   if(!pair.route&&pair.rounds.size===0&&!pair.done)pairs.delete(id)
  }
  return time
 }

 function pairKey(phoneKey){
  if(!isKey(phoneKey))fail('invalid-key')
  return {phone:Buffer.from(phoneKey),id:idOf(phoneKey)}
 }

 // A random one-time challenge for this exact pair, valid for 15 seconds.
 function challenge(phoneKey){
  const time=tick()
  const {phone,id}=pairKey(phoneKey)
  const existing=pairs.get(id)
  // Checked before anything is created: a refused challenge leaves no entry.
  if(pending>=MAX_PENDING||(existing&&existing.rounds.size>=MAX_PENDING_PER_PAIR))fail('too-many-challenges')
  let pair=existing
  if(!pair){
   if(pairs.size>=MAX_PAIRS)fail('too-many-pairs')
   // Rejects off-curve keys and a phone key equal to the Mac key.
   try{pairedVerifier({macKey:mac,phoneKey:phone})}catch{fail('invalid-key')}
   pair={phone,rounds:new Map(),done:null,route:null}
   pairs.set(id,pair)
  }
  const session=randomBytes(32).toString('hex')
  const expiresAt=time+ENROLL_TTL_MS
  pair.rounds.set(session,{session,expiresAt,agreed:{mac:false,phone:false},route:null})
  pending++
  return {session,expiresAt}
 }

 function find(session){
  for(const pair of pairs.values()){
   if(pair.done&&pair.done.session===session)return {pair,round:pair.done}
   const round=pair.rounds.get(session)
   if(round)return {pair,round}
  }
  return null
 }

 // Lookup never changes state, so it runs before verification. The signature
 // is checked against the exact pair of the round before anything else.
 function read(envelope,expected){
  // Time advances on every request: expired rounds are swept and a rollback
  // is refused before anything is read.
  const time=tick()
  if(!isPlainObject(envelope)||typeof envelope.session!=='string')fail('invalid-envelope')
  // A deadline that has passed is refused before the round is looked up, so a
  // round swept by its deadline and a forged past deadline both read as expired.
  // Nothing is learned from it and no state changes.
  if(Number.isSafeInteger(envelope.expiresAt)&&envelope.expiresAt<=time)fail('expired')
  const found=find(envelope.session)
  if(!found)fail('unknown-challenge')
  const parts=pairedVerifier({macKey:mac,phoneKey:found.pair.phone})(envelope)
  if(parts.expiresAt!==found.round.expiresAt)fail('challenge-mismatch')
  if(actionOf(parts.message)!==expected)fail('unknown-action')
  return {pair:found.pair,round:found.round,role:parts.role}
 }

 function drop(pair,session){
  if(pair.rounds.delete(session))pending--
 }

 // One side's signed agreement to this round. Each side may agree once.
 function agree(envelope){
  const {pair,round,role}=read(envelope,'agree')
  if(round.agreed[role])fail('replay')
  round.agreed[role]=true
  if(!round.agreed.mac||!round.agreed.phone)return {agreed:true,complete:false}
  // Both exact keys have agreed: the injected bind runs exactly once and is
  // the authority for the pair's route. It is told which route it replaces
  // and must do so atomically. A failed bind consumes the round and leaves
  // any existing route untouched.
  let route
  try{route=bind(Buffer.from(pair.phone),pair.route)}catch{
   drop(pair,round.session)
   fail('bind-failed')
  }
  if(!isRouteId(route)){
   drop(pair,round.session)
   fail('bind-failed')
  }
  // Every other round of this pair is void, including an earlier completed
  // one: its route is superseded and must never be handed out again. The
  // completed round stays readable for polling until its deadline.
  for(const session of [...pair.rounds.keys()])drop(pair,session)
  pair.done=round
  round.route=route
  pair.route=route
  return {agreed:true,complete:true}
 }

 // A side fetches the route with its own signature once both have agreed.
 function poll(envelope){
  const {round,role}=read(envelope,'poll')
  if(!round.agreed[role])fail('not-agreed')
  if(round.route===null)return {pending:true}
  return {route:round.route}
 }

 // Owner only. Discards the pair's pending rounds, the signatures made for
 // them and its registration. The clock is never read here: an anomalous
 // clock must not keep a phone reachable. When the injected revoke throws or
 // returns false, the challenges and completed polls are still void, the
 // registration is kept for a retry and no success is reported.
 function revokePair(phoneKey){
  const {id}=pairKey(phoneKey)
  const pair=pairs.get(id)
  if(!pair)return false
  let discarded=true
  if(pair.route){
   try{discarded=revoke(pair.route)!==false}catch{discarded=false}
  }
  pending-=pair.rounds.size
  pair.rounds.clear()
  pair.done=null
  if(!discarded)fail('revoke-failed')
  pairs.delete(id)
  return true
 }

 function routeOf(phoneKey){
  const {id}=pairKey(phoneKey)
  return pairs.get(id)?.route??null
 }

 function stats(){
  let completed=0
  for(const pair of pairs.values())if(pair.done)completed++
  return {pairs:pairs.size,pending,completed}
 }

 return Object.freeze({challenge,agree,poll,revoke:revokePair,routeOf,stats})
}
