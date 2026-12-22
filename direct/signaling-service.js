import {randomBytes} from 'node:crypto'
import {macDirectory} from './presence.js'
import {enrollment} from './enrollment.js'
import {hasDuplicateKeys,pairedVerifier,validateDeviceKey} from './signed-session.js'

const limit=180224
function requireValid(ok){if(!ok)throw Error('rejected')}
function fields(obj,names){
 requireValid(obj && Object.getPrototypeOf(obj)===Object.prototype &&
   Object.keys(obj).length===names.length && names.every(name=>Object.hasOwn(obj,name)))
}
function bytes(text,max){
 requireValid(typeof text==='string')
 const value=Buffer.from(text,'base64')
 requireValid(value.length>0&&value.length<=max&&value.toString('base64')===text)
 return value
}
function unpack(packet){
 fields(packet,['protocol','session','role','expiresAt','signature','message'])
 return {...packet,signature:bytes(packet.signature,72),message:bytes(packet.message,131072)}
}
function description(message,session,role){
 const {sdp}=JSON.parse(message.toString())
 requireValid(typeof sdp==='string' && message.equals(Buffer.from(JSON.stringify({
   sdp,seq:1,session,type:'description'
 }))))
 const lines=sdp.split('\r\n')
 requireValid(lines.pop()===''&&lines[0]==='v=0'&&lines.every(line=>/^[a-z]=[ -~]+$/.test(line)))
 // Keep the mailbox specific to the single SCTP stream used by the SDK.
 const allowed=[
  /^v=0$/, /^o=- [0-9]{1,20} [0-9]{1,20} IN IP[46] [0-9.:a-fA-F]+$/, /^s=-$/, /^t=0 0$/,
  /^c=IN IP[46] [0-9.:a-fA-F]+$/, /^m=application /, /^a=candidate:/,
  /^a=group:BUNDLE [0-9]+$/, /^a=msid-semantic: WMS(?: \*)?$/, /^a=extmap-allow-mixed$/,
  /^a=ice-(?:ufrag|pwd):[a-zA-Z0-9+/]{4,256}$/, /^a=ice-options:trickle(?: renomination)?$/,
  /^a=mid:[0-9]+$/, /^a=max-message-size:[0-9]{1,10}$/, /^a=end-of-candidates$/,
  /^a=(?:setup|fingerprint|sctp-port):/
 ]
 const names=new Set()
 for(const line of lines){
  requireValid(line.length<=1024&&allowed.some(rule=>rule.test(line)))
  if(line.startsWith('a=candidate:'))continue
  const name=line.startsWith('a=')?line.split(':',1)[0]:line[0]
  requireValid(!names.has(name))
  names.add(name)
 }
 function one(prefix,pattern){
  const found=lines.filter(line=>line.startsWith(prefix))
  requireValid(found.length===1&&pattern.test(found[0]))
 }
 one('m=',/^m=application [1-9]\d{0,4} UDP\/DTLS\/SCTP webrtc-datachannel$/)
 one('a=fingerprint:',/^a=fingerprint:sha-256 (?:[0-9a-f]{2}:){31}[0-9a-f]{2}$/i)
 one('a=setup:',role==='mac'?/^a=setup:actpass$/:/^a=setup:(active|passive)$/)
 one('a=sctp-port:',/^a=sctp-port:[1-9]\d{0,4}$/)
 requireValid(lines.some(line=>line.startsWith('a=candidate:')))
}

function mailbox(peer,verify){
 let call=null
 function sweep(){
  if(!call)return
  try{if(!peer.active())call=null}
  catch{call=null}
 }
 function dispatch(request){
  sweep()
  const {action,packet}=request
  if(action==='challenge'){
   fields(request,['id','action','operation'])
   return peer.challenge(request.operation)
  }
  fields(request,['id','action','packet'])
  const envelope=unpack(packet)
  const {role,session,message}=envelope
  if(action==='presence'){
   const result=peer.receive(envelope)
   if(result.session){
    call={...result,mac:null,phone:null}
    return result
   }
   if(!result.online)call=null
   sweep()
   return {...result,call:call&&{session:call.session,expiresAt:call.expiresAt,
    packet:call[role==='mac'?'phone':'mac']}}
  }
  requireValid(action==='signal')
  verify(envelope)
  requireValid(call&&session===call.session&&envelope.expiresAt===call.expiresAt)
  const hangup=message.equals(Buffer.from(JSON.stringify({seq:2,session,type:'hangup'})))
  if(!hangup){
   requireValid(!call[role]&&(role==='mac'||call.mac))
   description(message,session,role)
  }
  // signedSession performs ICE validation and consumes sequence numbers.
  // A policy violation terminates its session, so drop both cached packets.
  try{peer.negotiate(envelope)}catch(error){call=null;throw error}
  if(hangup)call=null
  else call[role]=packet
  return {accepted:true}
 }
 return {dispatch,sweep}
}

export async function startSignaling({macKey,now=Date.now,enrollOnly=true,routeDirectory,createServer,bindAddress,port,authority,allow=()=>true}){
 requireValid(typeof enrollOnly==='boolean')
 requireValid(routeDirectory===undefined||enrollOnly)
 const mac=Buffer.from(macKey)
 validateDeviceKey(mac)
 requireValid(typeof now==='function')
 const directory=macDirectory({macKey:mac,now})
 const routes=new Map()
 const registry=routeDirectory===undefined?null:
  (await import('./registration-store.js')).openRegistrations(routeDirectory,mac)
 let stopped=false
 function attach(phoneKey,id){
  const phone=Buffer.from(phoneKey)
  const verify=pairedVerifier({macKey:mac,phoneKey:phone})
  for(const [old,item] of routes)if(item.phone.equals(phone))routes.delete(old)
  routes.set(id,{phone,...mailbox(directory.bind(phone),verify)})
  return id
 }
 function bind(phoneKey){
  requireValid(!stopped)
  return attach(phoneKey,randomBytes(32).toString('hex'))
 }
 // Explicit, owner-only key rotation. Binding another independent phone must
 // never erase the other trusted phones on the same Mac.
 function replace(oldId,phoneKey){
  requireValid(!stopped && routes.has(oldId))
  const next=Buffer.from(phoneKey)
  pairedVerifier({macKey:mac,phoneKey:next})
  for(const [id,item] of routes)if(id!==oldId)requireValid(!item.phone.equals(next))
  revoke(oldId)
  return bind(next)
 }
 function revoke(id){
  const item=routes.get(id)
  if(!item)return false
  registry?.revoke(item.phone,id)
  routes.delete(id)
  return directory.revoke(item.phone)
 }
 // Enrollment bind: the route currently registered for this phone must still
 // be the one the enrollment round started from (or none at all). The check
 // and the replacement run in one synchronous step, so a route that changed
 // in between can never be overwritten. The replacement itself is the same
 // bind the owner mode uses: it drops the phone's old routes and rebuilds the
 // directory entry, which closes the previous presence generation.
 function bindPair(phoneKey,previousRoute){
  const current=[]
  for(const [id,item] of routes)if(item.phone.equals(phoneKey))current.push(id)
  requireValid(previousRoute===null?current.length===0:current.length===1&&current[0]===previousRoute)
  requireValid(!stopped)
  const next=randomBytes(32).toString('hex')
  registry?.save(phoneKey,previousRoute,next)
  return attach(phoneKey,next)
 }
 let enroll
 try{
  if(enrollOnly){
   const restored=registry?.restored??[]
   enroll=enrollment({macKey:mac,now,bind:bindPair,revoke,restored})
   for(const row of restored)attach(row.phone,row.route)
  }
 }catch{
  registry?.close()
  throw Error('invalid-registration')
 }
 const server=createServer({maxHeaderSize:4096,requestTimeout:5000,headersTimeout:5000,
                            connectionsCheckingInterval:1000},async(req,res)=>{
  function reply(status,data){
   res.writeHead(status,{'Content-Type':'application/json','Cache-Control':'no-store',Connection:'close'})
   res.end(JSON.stringify(data))
  }
  try{
   if(stopped||!allow(req)){reply(429,{error:'rejected'});return}
   requireValid(req.method==='POST'&&req.url==='/v1'&&req.headers.host===authority(server.address().port)&&
    !req.headers['transfer-encoding']&&!req.headers.expect&&
    !req.headers.origin&&req.headers['content-type']==='application/json'&&
    !req.headers['content-encoding']&&Number(req.headers['content-length'])<=limit)
   const chunks=[]
   for await(const chunk of req)chunks.push(chunk)
   const raw=new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks))
   requireValid(!stopped)
   const data=JSON.parse(raw)
   requireValid(!hasDuplicateKeys(raw))
   // Enrollment exists only in enrollOnly mode and only as these strict
   // requests. A challenge carries no route and reveals nothing but itself.
   if(enrollOnly&&Object.hasOwn(data,'op')){
    requireValid(data!==null&&typeof data==='object'&&!Array.isArray(data)&&
     Object.getPrototypeOf(data)===Object.prototype)
    if(data.op==='enroll-challenge'){
     fields(data,['op','phoneKey'])
     return reply(200,enroll.challenge(bytes(data.phoneKey,65)))
    }
    if(data.op==='retire-route'){
     fields(data,['op','packet'])
     const envelope=unpack(data.packet)
     const route=routes.get(envelope.session)
     requireValid(route)
     const verified=pairedVerifier({macKey:mac,phoneKey:route.phone})(envelope)
     const time=now()
     requireValid(Number.isSafeInteger(time)&&time>=0&&verified.role==='mac'&&
      verified.expiresAt>time&&verified.expiresAt-time<=60000&&
      verified.message.equals(Buffer.from('vcdirect-retire/1'))&&
      enroll.routeOf(route.phone)===verified.session)
     // The signed session is the exact random enrollment generation. Neither
     // a replay nor a delayed removal after re-pair can address another route.
     requireValid(enroll.revoke(route.phone))
     return reply(200,{retired:true})
    }
    requireValid(data.op==='enroll-agree'||data.op==='enroll-poll')
    fields(data,['op','packet'])
    const envelope=unpack(data.packet)
    return reply(200,data.op==='enroll-agree'?enroll.agree(envelope):enroll.poll(envelope))
   }
   const item=routes.get(data.id)
   requireValid(item)
   reply(200,item.dispatch(data))
  }catch(error){
   const code=['busy','offline','too-many-challenges','too-many-pairs'].includes(error.code)?error.code:'rejected'
   reply(400,{error:code})
  }
 })
 server.maxConnections=32
 server.setTimeout(10000)
 server.maxRequestsPerSocket=1
 await new Promise((resolve,reject)=>{
  server.once('error',reject)
  server.listen(port,bindAddress,resolve)
 }).catch(error=>{registry?.close();throw error})
 const timer=setInterval(()=>{for(const item of routes.values())item.sweep()},1000)
 const boundPort=server.address().port
 async function close(){
  if(stopped)return
  stopped=true
  clearInterval(timer)
  routes.clear()
  directory.revokeAll()
  try{await new Promise(resolve=>{server.close(resolve);server.closeAllConnections()})}
  finally{registry?.close()}
 }
 // Owner revocation by phone key. Returns false when the phone has no
 // registration; throws a fixed error when the route could not be discarded.
 if(enrollOnly)return {port:boundPort,revokePhone:phoneKey=>enroll.revoke(phoneKey),close}
 return {bind,replace,revoke,port:boundPort,close}
}
