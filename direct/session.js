import {negotiation} from './negotiation.js'

// In-memory signaling session for one call (N03). The caller authenticates
// the sender and injects its identity, so a message can never assert who sent
// it. Nothing is persisted, and no message can carry a selected pair or
// media. Every failure is a fixed error that never contains the input.
const MAX_ID_BYTES=128
const ENVELOPE=['session','seq','type']
const MESSAGE_FIELDS={
 description:[...ENVELOPE,'sdp'],
 trickle:[...ENVELOPE,'candidates'],
 hangup:ENVELOPE
}

function fail(code){
 const error=new Error('session: '+code)
 error.code=code
 throw error
}

function isId(value){
 return typeof value==='string'&&value.length>0&&Buffer.byteLength(value,'utf8')<=MAX_ID_BYTES
}

export function signalingSession({mac,phone,sessionId,expiresAt,now=Date.now}={}){
 if(!isId(mac)||!isId(phone)||mac===phone||!isId(sessionId)||typeof now!=='function'||!Number.isFinite(expiresAt))fail('invalid-session')
 const created=now()
 if(!Number.isFinite(created)||expiresAt<=created)fail('invalid-session')
 const sides=new Map([[mac,'mac'],[phone,'phone']])
 const sequences={mac:0,phone:0}
 const trickled={mac:0,phone:0}
 let lastSeen=created
 let state='active'
 let link=negotiation()

 // Terminal states drop the negotiation and every counter.
 function finish(next){
  state=next
  link.close()
  link=null
  sequences.mac=sequences.phone=0
  trickled.mac=trickled.phone=0
 }
 function live(){
  const at=now()
  if(state==='active'){
   if(!Number.isFinite(at)||at<lastSeen||at>=expiresAt)finish('expired')
   else lastSeen=at
  }
  return state
 }
 function active(){
  const current=live()
  if(current!=='active')fail('session-'+current)
  return link
 }
 // A rejected message must leave the session untouched, so everything is
 // checked before the first state change.
 function receive(identity,message){
  const side=sides.get(identity)
  if(!side)fail('unknown-identity')
  if(message===null||typeof message!=='object'||Array.isArray(message))fail('invalid-message')
  const proto=Object.getPrototypeOf(message)
  if(proto!==Object.prototype&&proto!==null)fail('invalid-message')
  if(message.session!==sessionId)fail('unknown-session')
  const current=active()
  const type=message.type
  if(typeof type!=='string'||!Object.hasOwn(MESSAGE_FIELDS,type))fail('unknown-type')
  const fields=MESSAGE_FIELDS[type]
  if(Object.keys(message).length!==fields.length||Object.getOwnPropertySymbols(message).length!==0||
     !fields.every(key=>Object.hasOwn(message,key)))fail('invalid-message')
  const seq=message.seq
  if(!Number.isSafeInteger(seq)||seq<1)fail('invalid-sequence')
  if(seq<=sequences[side])fail('stale-sequence')
  if(type==='hangup'){
   finish('closed')
   return true
  }
  sequences[side]=seq
  try{
   if(type==='description')current.description(side,message.sdp)
   else{
    current.trickle(side,message.candidates)
    trickled[side]+=message.candidates.length
   }
  }catch(error){
   // The negotiation closes itself on any violation; the session ends with it.
   finish('failed')
   throw error
  }
  return true
 }
 // Local transport stats only: the two types of the pair this side selected.
 function selected(localType,remoteType){
  const current=active()
  try{current.selected(localType,remoteType)}catch(error){
   finish('failed')
   throw error
  }
  return true
 }
 function status(){
  live()
  return Object.freeze({state,sequences:Object.freeze({...sequences}),trickleCandidates:Object.freeze({...trickled})})
 }
 function close(){
  if(live()==='active')finish('closed')
 }
 return Object.freeze({
  receive,
  selected,
  pathLost(){if(live()==='active')link.pathLost()},
  status,
  close,
  get pairTypesAllowed(){return live()==='active'&&link.pairTypesAllowed}
 })
}
