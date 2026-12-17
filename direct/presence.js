import {randomBytes,createHash} from 'node:crypto'
import {pairedVerifier,signedSession} from './signed-session.js'

const roles=Object.freeze({register:'mac',offline:'mac',lookup:'phone',dial:'phone'})
const token=()=>randomBytes(32).toString('hex')
function fail(code){
 const error=new Error('presence: '+code)
 error.code=code
 throw error
}

// One local, pre-authorized pairing generation. The owner must discard this
// instance on revoke/repair. No user payloads, endpoints or media are accepted.
export function presence(options){
 return createPresence(options,()=>false).api
}

function createPresence({macKey,phoneKey,now=Date.now}={},busy){
 const authenticate=pairedVerifier({macKey,phoneKey})
 const keys={macKey:Buffer.from(macKey),phoneKey:Buffer.from(phoneKey)}
 const pending=new Map()
 let last=-1,until=0,call=null,closed=false
 function close(){
  closed=true
  pending.clear()
  until=0
  call?.close()
  call=null
 }
 function tick(){
  if(closed)fail('closed')
  const time=now()
  if(!Number.isSafeInteger(time)||time<0||time<last||time>Number.MAX_SAFE_INTEGER-90000){
   close()
   fail('clock-invalid')
  }
  last=time
  for(const [id,ticket] of pending)if(ticket.expiresAt<=time)pending.delete(id)
  if(until && time>=until){
   until=0
   call?.close()
   call=null
  }
  if(call && call.status().state!=='active')call=null
  return time
 }
 function challenge(action){
  const time=tick()
  if(typeof action!=='string'||!Object.hasOwn(roles,action))fail('unknown-action')
  if(pending.size>=32)fail('too-many-challenges')
  const ticket=Object.freeze({session:token(),role:roles[action],action,expiresAt:time+15000})
  pending.set(ticket.session,ticket)
  return ticket
 }
 function receive(envelope){
  const time=tick()
  const {session,expiresAt,role,message}=authenticate(envelope)
  if(expiresAt<=time)fail('expired')
  const ticket=pending.get(session)
  if(!ticket)fail('unknown-challenge')
  if(ticket.role!==role||ticket.expiresAt!==expiresAt||
     !message.equals(Buffer.from('vcdirect-presence/1/'+ticket.action)))fail('challenge-mismatch')
  pending.delete(session)
  switch(ticket.action){
   case 'register':
    until=time+90000
    break
   case 'offline':
    pending.clear()
    until=0
    call?.close()
    call=null
    break
   case 'dial': {
    if(!until)fail('offline')
    if(call||busy())fail('busy')
    const sessionId=token(),deadline=Math.min(until,time+30000)
    call=signedSession({...keys,sessionId,expiresAt:deadline,now:()=>last})
    return {session:sessionId,expiresAt:deadline}
   }
  }
  return {online:until>time,expiresAt:until}
 }
 function negotiate(envelope){
  tick()
  if(!call)fail('no-call')
  return call.receive(envelope)
 }
 function active(){
  if(closed)return false
  tick()
  return call!==null
 }
 const api=Object.freeze({challenge,receive,negotiate,close,active})
 return {api,active}
}

// Local control plane for a single Mac. Only the trusted owner may bind
// or revoke peers. The signaling client receives the per-pair API only.
export function macDirectory({macKey,now=Date.now}){
 const mac=Buffer.from(macKey)
 const peers=new Map()
 const idOf=key=>createHash('sha256').update(key).digest('hex')
 function revoke(phoneKey){
  const id=idOf(phoneKey)
  peers.get(id)?.api.close()
  return peers.delete(id)
 }
 function bind(phoneKey){
  const id=idOf(phoneKey)
  const entry=createPresence({macKey:mac,phoneKey,now},()=>{
   for(const other of peers.values())if(other!==entry&&other.active())return true
   return false
  })
  revoke(phoneKey)
  peers.set(id,entry)
  return entry.api
 }
 function revokeAll(){
  for(const entry of peers.values())entry.api.close()
  peers.clear()
 }
 return Object.freeze({bind,revoke,revokeAll})
}
