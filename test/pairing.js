import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {createHash,createSign,generateKeyPairSync} from 'node:crypto'
import {PAIRING_PROTOCOL,pairingCheckCode,pairingCommitment,pairingHandshake,pairingSigningInput,pairingTranscript} from '../direct/pairing.js'

// Synthetic keys and pairing ids only. The "network" is a direct call from one
// side to the other: no socket, no file, no real credential.
const PAIRING='pairing-0001'
const TTL=120000
const ZERO=Buffer.alloc(32)
const OTHER_ROLE={mac:'phone',phone:'mac'}
const IDENTITY_FIELDS=['protocol','role','pairing','peerKey','peerFingerprint','macFingerprint','phoneFingerprint','verifiedAt']
const SIGNED_FIELDS=['protocol','pairing','role','step','key','commitment','nonce','previous','signature']
let clock=1000
const now=()=>clock

function keyPair(){
 const {publicKey,privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'})
 const jwk=publicKey.export({format:'jwk'})
 const key=Buffer.concat([Buffer.from([4]),Buffer.from(jwk.x,'base64url'),Buffer.from(jwk.y,'base64url')])
 return {publicKey:key,privateKey}
}
const MAC=keyPair(),PHONE=keyPair(),OTHER=keyPair(),FOURTH=keyPair()
const sha=(key)=>createHash('sha256').update(key).digest('hex')
const same=(a,b)=>Buffer.from(a).equals(Buffer.from(b))

function fails(run,code){
 let thrown
 try{run()}catch(error){thrown=error}
 assert.ok(thrown instanceof Error,'expected '+code)
 assert.equal(thrown.code,code)
 assert.equal(thrown.message,'pairing: '+code)
 assert.deepEqual(Object.keys(thrown),['code'])
 return thrown
}
function failsQuietly(run,code,marker){
 const error=fails(run,code)
 assert.ok(!error.message.includes(marker))
 assert.ok(!error.code.includes(marker))
 assert.ok(!String(error.stack).includes(marker))
}

function start(options={}){
 clock=1000
 const mac=pairingHandshake({role:'mac',key:MAC,pairingId:PAIRING,now,ttlMs:TTL,...options.mac})
 const invite=mac.invite()
 clock+=options.phoneDelay??0
 const phone=pairingHandshake({role:'phone',key:PHONE,invite,now,ttlMs:TTL,...options.phone})
 return {mac,phone,invite}
}
// Up to the point where both sides show the code.
function revealed(options){
 const sides=start(options)
 const offer=sides.phone.offer()
 const answer=sides.mac.receive(offer)
 const reveal=sides.phone.receive(answer)
 assert.equal(sides.mac.receive(reveal),null)
 return {...sides,offer,answer,reveal}
}
// The phone confirms first, then the mac: the order P04 describes.
function paired(options){
 const sides=revealed(options)
 const code=sides.mac.checkCode()
 const phoneAccept=sides.phone.confirm(code)
 assert.equal(sides.mac.receive(phoneAccept),null)
 const macAccept=sides.mac.confirm(code)
 assert.equal(sides.phone.receive(macAccept),null)
 return {...sides,code,phoneAccept,macAccept}
}
// Sign a well-formed message with an arbitrary key, for negative cases.
function signed(message,privateKey){
 return {...message,signature:createSign('sha256').update(pairingSigningInput(message)).sign({key:privateKey,dsaEncoding:'der'})}
}
const flip=(buffer,index)=>{
 const out=Buffer.from(buffer)
 out[index]^=1
 return out
}
// One changed byte or value per signed field, with the structure kept valid.
function* tampered(message){
 for(const name of SIGNED_FIELDS){
  if(!Object.hasOwn(message,name))continue
  const copy={...message}
  let code='bad-signature'
  if(name==='protocol')copy.protocol='vcdirect-pairing/1'
  else if(name==='pairing')copy.pairing=message.pairing+'-x'
  else if(name==='role')copy.role=OTHER_ROLE[message.role]
  else if(name==='step'){
   copy.step=message.step==='reject'?'accept':'reject'
   if(Object.hasOwn(message,'nonce'))code='invalid-message'
  }else if(name==='key')copy.key=Buffer.from(OTHER.publicKey)
  else copy[name]=flip(message[name],name==='signature'?5:0)
  yield {name,message:copy,code}
 }
}
const status=(side)=>({...side.status()})
const headAfter=(previous,message)=>pairingTranscript(previous,pairingSigningInput(message))
// The four heads of an exchanged handshake, as either side computes them.
function headsOf(sides){
 const invite=headAfter(ZERO,sides.invite)
 const offer=headAfter(invite,sides.offer)
 const answer=headAfter(offer,sides.answer)
 return {invite,offer,answer,reveal:headAfter(answer,sides.reveal)}
}
// The one head both sides hold once the reveal is exchanged.
const revealHead=(sides)=>headsOf(sides).reveal
// The code an observer derives from the messages alone.
function codeOf(messages){
 let transcript=ZERO
 for(const message of messages)transcript=independent.transcript(transcript,independent.input(message))
 const [invite,offer,answer,reveal]=messages
 return independent.code({protocol:PAIRING_PROTOCOL,pairing:invite.pairing,macKey:invite.key,phoneKey:offer.key,
  macCommitment:invite.commitment,phoneCommitment:offer.commitment,macNonce:answer.nonce,phoneNonce:reveal.nonce,
  transcript})
}

// Independent implementation of the byte contract in direct/pairing.js.
function field(value){
 const data=Buffer.isBuffer(value)?value:Buffer.from(value,'utf8')
 const out=Buffer.alloc(4+data.length)
 out.writeUInt32BE(data.length,0)
 data.copy(out,4)
 return out
}
const join=(...parts)=>Buffer.concat(parts.map(field))
const independent={
 input(message){
  const parts=[Buffer.from('vcdirect-pair/2','ascii'),message.protocol,message.pairing,message.role,
   message.step,Buffer.from(message.key),Buffer.from(message.commitment)]
  if(Object.hasOwn(message,'nonce'))parts.push(Buffer.from(message.nonce))
  parts.push(Buffer.from(message.previous))
  return join(...parts)
 },
 commitment({protocol,pairing,role,key,nonce}){
  return createHash('sha256').update(join(Buffer.from('vcdirect-pair-commit/2','ascii'),protocol,pairing,role,key,nonce)).digest()
 },
 transcript(previous,input){
  return createHash('sha256').update(join(previous,input)).digest()
 },
 code(material){
  const digest=createHash('sha256').update(join(Buffer.from('vcdirect-pair-check/2','ascii'),material.protocol,
   material.pairing,Buffer.from('mac','ascii'),Buffer.from(material.macKey),Buffer.from('phone','ascii'),
   Buffer.from(material.phoneKey),Buffer.from(material.macCommitment),Buffer.from(material.phoneCommitment),
   Buffer.from(material.macNonce),Buffer.from(material.phoneNonce),Buffer.from(material.transcript))).digest()
  return (digest.readUInt32BE(0)%1000000).toString().padStart(6,'0')
 }
}

test('both sides show the same six-digit code and reach verified',()=>{
 const sides=paired()
 assert.match(sides.code,/^[0-9]{6}$/)
 assert.equal(sides.phone.checkCode(),sides.code)
 assert.equal(status(sides.mac).state,'verified')
 assert.equal(status(sides.phone).state,'verified')
})

test('states follow the message order',()=>{
 const {mac,phone}=start()
 assert.deepEqual(status(mac),{state:'awaiting-offer',role:'mac',pairing:PAIRING,expiresAt:1000+TTL})
 assert.deepEqual(status(phone),{state:'new',role:'phone',pairing:PAIRING,expiresAt:1000+TTL})
 const offer=phone.offer()
 assert.equal(status(phone).state,'awaiting-answer')
 const answer=mac.receive(offer)
 assert.equal(status(mac).state,'awaiting-reveal')
 const reveal=phone.receive(answer)
 assert.equal(status(phone).state,'confirming')
 assert.equal(mac.receive(reveal),null)
 assert.equal(status(mac).state,'confirming')
 const code=mac.checkCode()
 const phoneAccept=phone.confirm(code)
 assert.equal(status(phone).state,'awaiting-accept')
 assert.equal(status(mac).state,'confirming')
 assert.equal(mac.receive(phoneAccept),null)
 assert.equal(status(mac).state,'confirming')
 const macAccept=mac.confirm(code)
 assert.equal(status(mac).state,'verified')
 assert.equal(phone.receive(macAccept),null)
 assert.equal(status(phone).state,'verified')
})

test('the mac may confirm before the phone does',()=>{
 const sides=revealed()
 const code=sides.phone.checkCode()
 const macAccept=sides.mac.confirm(code)
 assert.equal(status(sides.mac).state,'awaiting-accept')
 // Until the phone confirms, the mac has nothing to save.
 fails(()=>sides.mac.take(),'pairing-awaiting-accept')
 const phoneAccept=sides.phone.confirm(code)
 assert.equal(sides.mac.receive(phoneAccept),null)
 assert.equal(status(sides.mac).state,'verified')
 assert.equal(sides.phone.receive(macAccept),null)
 assert.equal(status(sides.phone).state,'verified')
})

test('both sides may confirm at once, with the accepts crossing',()=>{
 const sides=revealed()
 const code=sides.mac.checkCode()
 // Neither side has seen the other's accept when it confirms.
 const macAccept=sides.mac.confirm(code)
 const phoneAccept=sides.phone.confirm(code)
 assert.equal(status(sides.mac).state,'awaiting-accept')
 assert.equal(status(sides.phone).state,'awaiting-accept')
 assert.equal(sides.mac.receive(phoneAccept),null)
 assert.equal(sides.phone.receive(macAccept),null)
 assert.equal(status(sides.mac).state,'verified')
 assert.equal(status(sides.phone).state,'verified')
 // Each accept is taken once.
 fails(()=>sides.mac.receive(phoneAccept),'pairing-verified')
 assert.equal(sides.mac.take().peerFingerprint,sha(PHONE.publicKey))
})

test('both accepts are signed over the one head after the reveal',()=>{
 const sides=revealed()
 const head=revealHead(sides)
 const code=sides.mac.checkCode()
 // Phone first.
 const phoneAccept=sides.phone.confirm(code)
 assert.ok(same(phoneAccept.previous,head))
 assert.equal(sides.mac.receive(phoneAccept),null)
 // Mac first: its accept is over the same head, although the chain did not move.
 const macAccept=sides.mac.confirm(code)
 assert.ok(same(macAccept.previous,head))
 assert.equal(sides.phone.receive(macAccept),null)
 assert.equal(status(sides.mac).state,'verified')
 assert.equal(status(sides.phone).state,'verified')
 // Crossing: neither side has seen the other's accept, and both are over
 // that one head.
 const fresh=revealed()
 const crossedHead=revealHead(fresh)
 const crossedCode=fresh.mac.checkCode()
 const crossedMac=fresh.mac.confirm(crossedCode)
 const crossedPhone=fresh.phone.confirm(crossedCode)
 assert.ok(same(crossedMac.previous,crossedHead))
 assert.ok(same(crossedPhone.previous,crossedHead))
 assert.equal(fresh.mac.receive(crossedPhone),null)
 assert.equal(fresh.phone.receive(crossedMac),null)
 assert.equal(status(fresh.mac).state,'verified')
 assert.equal(status(fresh.phone).state,'verified')
})

test('an accept signed over an earlier head is refused',()=>{
 const sides=revealed()
 const heads=headsOf(sides)
 const code=sides.mac.checkCode()
 const before={mac:status(sides.mac),phone:status(sides.phone)}
 // The real keys and valid signatures, but not the head after the reveal.
 for(const name of ['invite','offer','answer']){
  const earlyPhone=signed({...sides.offer,step:'accept',previous:heads[name]},PHONE.privateKey)
  fails(()=>sides.mac.receive(earlyPhone),'transcript-mismatch',name)
  assert.deepEqual(status(sides.mac),before.mac)
  const earlyMac=signed({...sides.invite,step:'accept',previous:heads[name]},MAC.privateKey)
  fails(()=>sides.phone.receive(earlyMac),'transcript-mismatch',name)
  assert.deepEqual(status(sides.phone),before.phone)
 }
 // A head that is not part of this handshake at all.
 fails(()=>sides.mac.receive(signed({...sides.offer,step:'accept',previous:Buffer.alloc(32,3)},PHONE.privateKey)),'transcript-mismatch')
 fails(()=>sides.phone.receive(signed({...sides.invite,step:'accept',previous:Buffer.alloc(32,3)},MAC.privateKey)),'transcript-mismatch')
 assert.deepEqual(status(sides.mac),before.mac)
 assert.deepEqual(status(sides.phone),before.phone)
 // The refused accepts left nothing behind: the real ones still verify.
 assert.equal(sides.mac.receive(sides.phone.confirm(code)),null)
 assert.equal(sides.phone.receive(sides.mac.confirm(code)),null)
 assert.equal(status(sides.mac).state,'verified')
 assert.equal(sides.mac.take().peerFingerprint,sha(PHONE.publicKey))
})

test('the code does not depend on the signature bytes',()=>{
 const sides=start()
 const invite=sides.invite
 const offer=sides.phone.offer()
 const answer=sides.mac.receive(offer)
 const reveal=sides.phone.receive(answer)
 const phoneCode=sides.phone.checkCode()
 // The same inputs signed again: different, still valid, signatures.
 const invite2=signed(invite,MAC.privateKey)
 const offer2=signed(offer,PHONE.privateKey)
 const answer2=signed(answer,MAC.privateKey)
 const reveal2=signed(reveal,PHONE.privateKey)
 const original=[invite,offer,answer,reveal]
 const again=[invite2,offer2,answer2,reveal2]
 for(let i=0;i<original.length;i++){
  assert.ok(!same(original[i].signature,again[i].signature))
  assert.ok(pairingSigningInput(original[i]).equals(pairingSigningInput(again[i])))
 }
 // An observer derives one code from either set of signatures.
 assert.equal(codeOf(original),phoneCode)
 assert.equal(codeOf(again),phoneCode)
 // Version 1 chained the signature bytes. There the two sets would differ,
 // which is what let the last signer try signatures until a code came out.
 const chained=(messages)=>{
  let head=ZERO
  for(const message of messages)head=createHash('sha256').update(join(head,independent.input(message),Buffer.from(message.signature))).digest()
  return head
 }
 assert.ok(!same(chained(original),chained(again)))
 // The mac is given the re-signed reveal and shows the phone's code.
 assert.equal(sides.mac.receive(reveal2),null)
 assert.equal(sides.mac.checkCode(),phoneCode)
 // The accept is bound to the same head whichever reveal signature came.
 const phoneAccept=sides.phone.confirm(phoneCode)
 assert.ok(same(phoneAccept.previous,headAfter(headAfter(answer.previous,answer),reveal)))
 assert.equal(sides.mac.receive(phoneAccept),null)
 assert.equal(sides.phone.receive(sides.mac.confirm(phoneCode)),null)
 assert.equal(status(sides.mac).state,'verified')
 assert.equal(sides.mac.take().peerFingerprint,sha(PHONE.publicKey))
})

test('take returns the peer identity once and nothing else',()=>{
 const sides=paired()
 const identity=sides.mac.take()
 assert.deepEqual(Object.keys(identity),IDENTITY_FIELDS)
 assert.deepEqual(identity,{
  protocol:PAIRING_PROTOCOL,role:'mac',pairing:PAIRING,
  peerKey:new Uint8Array(PHONE.publicKey),peerFingerprint:sha(PHONE.publicKey),
  macFingerprint:sha(MAC.publicKey),phoneFingerprint:sha(PHONE.publicKey),
  verifiedAt:clock
 })
 assert.ok(identity.peerKey instanceof Uint8Array&&!(identity.peerKey instanceof Buffer))
 assert.ok(Object.isFrozen(identity))
 // A fresh copy: changing it cannot reach the handshake.
 identity.peerKey.fill(0)
 assert.equal(status(sides.mac).state,'consumed')
 fails(()=>sides.mac.take(),'pairing-consumed')
 fails(()=>sides.mac.checkCode(),'pairing-consumed')
 fails(()=>sides.mac.receive(sides.phoneAccept),'pairing-consumed')
 assert.equal(sides.phone.checkCode(),sides.code)
 assert.deepEqual(sides.phone.take(),{
  protocol:PAIRING_PROTOCOL,role:'phone',pairing:PAIRING,
  peerKey:new Uint8Array(MAC.publicKey),peerFingerprint:sha(MAC.publicKey),
  macFingerprint:sha(MAC.publicKey),phoneFingerprint:sha(PHONE.publicKey),
  verifiedAt:clock
 })
})

test('take is refused at every state before verified',()=>{
 const {mac,phone}=start()
 fails(()=>mac.take(),'pairing-awaiting-offer')
 fails(()=>phone.take(),'pairing-new')
 const offer=phone.offer()
 fails(()=>phone.take(),'pairing-awaiting-answer')
 const answer=mac.receive(offer)
 fails(()=>mac.take(),'pairing-awaiting-reveal')
 const reveal=phone.receive(answer)
 fails(()=>phone.take(),'pairing-confirming')
 mac.receive(reveal)
 fails(()=>mac.take(),'pairing-confirming')
 const accept=phone.confirm(phone.checkCode())
 fails(()=>phone.take(),'pairing-awaiting-accept')
 mac.receive(accept)
 assert.equal(status(mac).state,'confirming')
})

test('every message is a plain object with exactly the documented fields',()=>{
 const sides=paired()
 const base=['protocol','role','step','pairing','key','commitment','previous','signature']
 const opened=['protocol','role','step','pairing','key','commitment','nonce','previous','signature']
 const expected={invite:base,offer:base,answer:opened,reveal:opened,accept:base,reject:base}
 const steps={invite:'invite',offer:'offer',answer:'answer',reveal:'reveal',phoneAccept:'accept',macAccept:'accept'}
 const roles={invite:'mac',offer:'phone',answer:'mac',reveal:'phone',phoneAccept:'phone',macAccept:'mac'}
 for(const [name,message] of Object.entries({invite:sides.invite,offer:sides.offer,answer:sides.answer,
  reveal:sides.reveal,phoneAccept:sides.phoneAccept,macAccept:sides.macAccept})){
  const step=steps[name]
  assert.equal(Object.getPrototypeOf(message),Object.prototype)
  assert.deepEqual(Object.keys(message),expected[step])
  assert.equal(message.protocol,PAIRING_PROTOCOL)
  assert.equal(message.role,roles[name])
  assert.equal(message.pairing,PAIRING)
  assert.equal(message.step,step)
  assert.ok(same(message.key,roles[name]==='phone'?PHONE.publicKey:MAC.publicKey))
  assert.equal(message.commitment.length,32)
  assert.equal(message.previous.length,32)
  assert.equal(message.signature.length>=8&&message.signature.length<=72,true)
  if(Object.hasOwn(message,'nonce'))assert.equal(message.nonce.length,32)
 }
 const reject=start().mac.reject()
 assert.deepEqual(Object.keys(reject),expected.reject)
 assert.equal(reject.step,'reject')
})

test('the code follows the documented byte contract over the whole handshake',()=>{
 const sides=revealed()
 let head=ZERO
 for(const message of [sides.invite,sides.offer,sides.answer,sides.reveal]){
  const input=independent.input(message)
  assert.ok(input.equals(pairingSigningInput(message)),message.step)
  head=independent.transcript(head,input)
 }
 const material={
  protocol:PAIRING_PROTOCOL,pairing:PAIRING,
  macKey:MAC.publicKey,phoneKey:PHONE.publicKey,
  macCommitment:sides.invite.commitment,phoneCommitment:sides.offer.commitment,
  macNonce:sides.answer.nonce,phoneNonce:sides.reveal.nonce,transcript:head
 }
 assert.equal(pairingCheckCode(material),independent.code(material))
 assert.equal(sides.mac.checkCode(),independent.code(material))
 assert.equal(sides.phone.checkCode(),independent.code(material))
 assert.ok(pairingCommitment({protocol:PAIRING_PROTOCOL,pairing:PAIRING,role:'mac',key:MAC.publicKey,nonce:sides.answer.nonce})
  .equals(sides.invite.commitment))
 assert.ok(pairingCommitment({protocol:PAIRING_PROTOCOL,pairing:PAIRING,role:'phone',key:PHONE.publicKey,nonce:sides.reveal.nonce})
  .equals(sides.offer.commitment))
 // The commitment is bound to its context, not just to the challenge.
 const moved=pairingCommitment({protocol:PAIRING_PROTOCOL,pairing:PAIRING,role:'phone',key:PHONE.publicKey,nonce:sides.answer.nonce})
 assert.ok(!moved.equals(sides.invite.commitment))
})

test('the code changes when any part of the handshake content changes',()=>{
 const sides=revealed()
 const material={
  protocol:PAIRING_PROTOCOL,pairing:PAIRING,
  macKey:Buffer.from(MAC.publicKey),phoneKey:Buffer.from(PHONE.publicKey),
  macCommitment:Buffer.from(sides.invite.commitment),phoneCommitment:Buffer.from(sides.offer.commitment),
  macNonce:Buffer.from(sides.answer.nonce),phoneNonce:Buffer.from(sides.reveal.nonce),
  transcript:revealHead(sides)
 }
 const base=pairingCheckCode(material)
 const changes={
  protocol:'vcdirect-pairing/1',pairing:PAIRING+'-x',
  macKey:flip(material.macKey,10),phoneKey:flip(material.phoneKey,10),
  macCommitment:flip(material.macCommitment,0),phoneCommitment:flip(material.phoneCommitment,0),
  macNonce:flip(material.macNonce,0),phoneNonce:flip(material.phoneNonce,0),
  transcript:flip(material.transcript,0)
 }
 for(const [name,value] of Object.entries(changes)){
  const changed=pairingCheckCode({...material,[name]:value})
  assert.match(changed,/^[0-9]{6}$/)
  assert.notEqual(changed,base,name)
 }
 // Swapping the two sides is a different handshake.
 const swapped=pairingCheckCode({...material,macKey:material.phoneKey,phoneKey:material.macKey,
  macCommitment:material.phoneCommitment,phoneCommitment:material.macCommitment,
  macNonce:material.phoneNonce,phoneNonce:material.macNonce})
 assert.notEqual(swapped,base)
})

test('a different pairing id or phone key gives a different code',()=>{
 const first=revealed().mac.checkCode()
 assert.notEqual(revealed({mac:{pairingId:'pairing-0002'}}).mac.checkCode(),first)
 assert.notEqual(revealed({phone:{key:OTHER}}).mac.checkCode(),first)
})

test('independent handshakes agree on the code and do not repeat it',()=>{
 const codes=new Set()
 for(let i=0;i<25;i++){
  const sides=revealed()
  assert.equal(sides.mac.checkCode(),sides.phone.checkCode())
  codes.add(sides.mac.checkCode())
 }
 assert.equal(codes.size,25)
})

test('neither side can steer the code by choosing its challenge late',()=>{
 // The phone reveals last, but it committed in the offer, before it saw the
 // mac's challenge: another challenge is a signature failure, and re-signing
 // it is a commitment failure.
 const {mac,phone}=start()
 const offer=phone.offer()
 const answer=mac.receive(offer)
 const reveal=phone.receive(answer)
 const before=status(mac)
 fails(()=>mac.receive({...reveal,nonce:flip(reveal.nonce,0)}),'bad-signature')
 fails(()=>mac.receive(signed({...reveal,nonce:flip(reveal.nonce,0)},PHONE.privateKey)),'commitment-mismatch')
 assert.deepEqual(status(mac),before)
 // The mac committed in the invite, before it ever saw the phone's offer.
 const {mac:mac2,phone:phone2}=start()
 const offer2=phone2.offer()
 const answer2=mac2.receive(offer2)
 fails(()=>phone2.receive({...answer2,nonce:flip(answer2.nonce,0)}),'bad-signature')
 fails(()=>phone2.receive(signed({...answer2,nonce:flip(answer2.nonce,0)},MAC.privateKey)),'commitment-mismatch')
 assert.equal(status(phone2).state,'awaiting-answer')
 // Both challenges are 32 fresh bytes for every handshake.
 assert.equal(answer.nonce.length,32)
 assert.equal(reveal.nonce.length,32)
 assert.ok(!same(answer.nonce,answer2.nonce))
 assert.ok(!same(mac.invite().commitment,mac2.invite().commitment))
})

test('a tampered invite is refused when the phone starts',()=>{
 const mac=pairingHandshake({role:'mac',key:MAC,pairingId:PAIRING,now,ttlMs:TTL})
 const invite=mac.invite()
 for(const variant of tampered(invite)){
  fails(()=>pairingHandshake({role:'phone',key:PHONE,invite:variant.message,now,ttlMs:TTL}),variant.code,variant.name)
 }
 // The untampered invite is still usable: the phone copies every field.
 assert.equal(pairingHandshake({role:'phone',key:PHONE,invite,now,ttlMs:TTL}).status().state,'new')
})

test('a tampered offer, answer or reveal is refused and changes nothing',()=>{
 const {mac,phone}=start()
 const offer=phone.offer()
 const before={mac:status(mac),phone:status(phone)}
 for(const variant of tampered(offer)){
  fails(()=>mac.receive(variant.message),variant.code,variant.name)
  assert.deepEqual(status(mac),before.mac)
 }
 const answer=mac.receive(offer)
 for(const variant of tampered(answer)){
  fails(()=>phone.receive(variant.message),variant.code,variant.name)
  assert.deepEqual(status(phone),before.phone)
 }
 const reveal=phone.receive(answer)
 const beforeReveal=status(mac)
 for(const variant of tampered(reveal)){
  fails(()=>mac.receive(variant.message),variant.code,variant.name)
  assert.deepEqual(status(mac),beforeReveal)
 }
 assert.equal(status(mac).state,'awaiting-reveal')
})

test('a tampered accept is refused and changes nothing',()=>{
 const sides=revealed()
 const code=sides.mac.checkCode()
 const phoneAccept=sides.phone.confirm(code)
 assert.equal(sides.mac.receive(phoneAccept),null)
 const before=status(sides.mac)
 for(const variant of tampered(phoneAccept)){
  fails(()=>sides.mac.receive(variant.message),variant.code,variant.name)
  assert.deepEqual(status(sides.mac),before)
 }
 const macAccept=sides.mac.confirm(code)
 const beforePhone=status(sides.phone)
 for(const variant of tampered(macAccept)){
  fails(()=>sides.phone.receive(variant.message),variant.code,variant.name)
  assert.deepEqual(status(sides.phone),beforePhone)
 }
 assert.equal(status(sides.mac).state,'verified')
 assert.equal(status(sides.phone).state,'awaiting-accept')
})

test('a tampered reject is refused and changes nothing',()=>{
 const sides=revealed()
 const reject=sides.mac.reject()
 assert.equal(status(sides.mac).state,'rejected')
 const before=status(sides.phone)
 for(const variant of tampered(reject)){
  fails(()=>sides.phone.receive(variant.message),variant.code,variant.name)
  assert.deepEqual(status(sides.phone),before)
 }
})

test('a malformed message is refused without touching the handshake',()=>{
 const {mac,phone}=start()
 const offer=phone.offer()
 const before=status(mac)
 const malformed=[
  null,undefined,'offer',42,[],Buffer.from('offer'),
  {...offer,extra:1},{...offer,nonce:Buffer.alloc(32)},
  {...offer,key:offer.key.subarray(0,64)},{...offer,key:Buffer.concat([Buffer.from([5]),offer.key.subarray(1)])},
  {...offer,commitment:Buffer.alloc(31)},{...offer,previous:Buffer.alloc(33)},
  {...offer,signature:Buffer.alloc(7)},{...offer,signature:Buffer.alloc(73)},
  {...offer,protocol:''},{...offer,protocol:'x'.repeat(65)},{...offer,protocol:'\uD800'},
  {...offer,pairing:''},{...offer,pairing:'p'.repeat(129)},{...offer,pairing:'\uDC00'},
  {...offer,role:'server'},{...offer,role:1},{...offer,step:'hello'},{...offer,step:7},{...offer,step:'toString'},
  {...offer,key:'x'.repeat(65)},{...offer,key:new Array(65).fill(4)},
  {...offer,commitment:new Uint8Array(32).fill(1).buffer}
 ]
 for(const message of malformed)fails(()=>mac.receive(message),'invalid-message')
 // A key that is not a point on P-256 is a bad message, not a crash.
 const offCurve={...offer,key:Buffer.concat([Buffer.from([4]),Buffer.alloc(64)])}
 fails(()=>mac.receive(offCurve),'invalid-message')
 assert.deepEqual(status(mac),before)
 // A message handed over is copied: changing it afterwards has no effect.
 const answer=mac.receive(offer)
 offer.key.fill(0)
 offer.signature.fill(0)
 assert.ok(same(answer.key,MAC.publicKey))
 assert.equal(phone.receive(answer).step,'reveal')
})

test('a wrong code is refused and yields no trust',()=>{
 const sides=revealed()
 const code=sides.mac.checkCode()
 const wrong=code==='000000'?'000001':'000000'
 failsQuietly(()=>sides.mac.confirm(wrong),'code-mismatch',wrong)
 assert.equal(status(sides.mac).state,'rejected')
 fails(()=>sides.mac.take(),'pairing-rejected')
 fails(()=>sides.mac.checkCode(),'pairing-rejected')
 fails(()=>sides.mac.confirm(code),'pairing-rejected')
 // The phone may still confirm for itself; the mac stays closed.
 const phoneAccept=sides.phone.confirm(code)
 fails(()=>sides.mac.receive(phoneAccept),'pairing-rejected')
 assert.equal(status(sides.phone).state,'awaiting-accept')
})

test('a wrong code on the phone side is refused too',()=>{
 const sides=revealed()
 const code=sides.phone.checkCode()
 const wrong=code==='999999'?'999998':'999999'
 fails(()=>sides.phone.confirm(wrong),'code-mismatch')
 assert.equal(status(sides.phone).state,'rejected')
 const macAccept=sides.mac.confirm(code)
 fails(()=>sides.phone.receive(macAccept),'pairing-rejected')
 fails(()=>sides.phone.take(),'pairing-rejected')
 assert.equal(status(sides.mac).state,'awaiting-accept')
 fails(()=>sides.mac.take(),'pairing-awaiting-accept')
})

test('a code that is not six digits is a caller error, not a guess',()=>{
 const sides=revealed()
 const code=sides.mac.checkCode()
 for(const entered of [undefined,null,123456,'',code.slice(0,5),code+'0',' '+code,code.replace(/[0-9]/,'a'),['1','2','3','4','5','6']]){
  fails(()=>sides.mac.confirm(entered),'invalid-code')
 }
 assert.equal(status(sides.mac).state,'confirming')
 assert.equal(sides.mac.confirm(code).step,'accept')
})

test('confirm and the code are refused until both challenges are open',()=>{
 const {mac,phone}=start()
 fails(()=>mac.confirm('123456'),'pairing-awaiting-offer')
 fails(()=>mac.checkCode(),'pairing-awaiting-offer')
 fails(()=>phone.confirm('123456'),'pairing-new')
 fails(()=>phone.checkCode(),'pairing-new')
 const offer=phone.offer()
 fails(()=>phone.confirm('123456'),'pairing-awaiting-answer')
 fails(()=>phone.checkCode(),'pairing-awaiting-answer')
 const answer=mac.receive(offer)
 fails(()=>mac.confirm('123456'),'pairing-awaiting-reveal')
 fails(()=>mac.checkCode(),'pairing-awaiting-reveal')
 const reveal=phone.receive(answer)
 const code=phone.checkCode()
 assert.match(code,/^[0-9]{6}$/)
 assert.equal(mac.receive(reveal),null)
 assert.equal(mac.checkCode(),code)
 assert.equal(phone.confirm(code).step,'accept')
 fails(()=>phone.confirm(code),'pairing-awaiting-accept')
 assert.equal(phone.checkCode(),code)
})

test('the phone can refuse at every step and the mac learns of it once bound',()=>{
 // new: the mac has seen no offer, so it cannot tell this phone from any
 // other and does not act on the rejection. Its invitation stays open.
 let sides=start()
 let reject=sides.phone.reject()
 assert.equal(reject.step,'reject')
 assert.equal(status(sides.phone).state,'rejected')
 fails(()=>sides.mac.receive(reject),'unbound-peer')
 assert.equal(status(sides.mac).state,'awaiting-offer')

 // awaiting-answer: the rejection was sent before the offer reached the mac.
 // It is refused while the mac is unbound and counts once the offer is in.
 sides=start()
 const offer=sides.phone.offer()
 reject=sides.phone.reject()
 fails(()=>sides.mac.receive(reject),'unbound-peer')
 assert.equal(status(sides.mac).state,'awaiting-offer')
 const answer=sides.mac.receive(offer)
 assert.equal(answer.step,'answer')
 assert.equal(sides.mac.receive(reject),null)
 assert.equal(status(sides.mac).state,'rejected')
 fails(()=>sides.mac.receive(answer),'pairing-rejected')

 // confirming: the reveal may not have reached the mac yet
 sides=revealed()
 reject=sides.phone.reject()
 assert.equal(status(sides.phone).state,'rejected')
 assert.equal(sides.mac.receive(reject),null)
 assert.equal(status(sides.mac).state,'rejected')
 fails(()=>sides.mac.take(),'pairing-rejected')

 // awaiting-accept: the accept may not have reached the mac yet
 sides=revealed()
 sides.phone.confirm(sides.phone.checkCode())
 reject=sides.phone.reject()
 fails(()=>sides.phone.reject(),'pairing-rejected')
 assert.equal(sides.mac.receive(reject),null)
 assert.equal(status(sides.mac).state,'rejected')
})

test('the mac can refuse at every step and the phone learns of it',()=>{
 let sides=start()
 let reject=sides.mac.reject()
 assert.equal(status(sides.mac).state,'rejected')
 assert.equal(sides.phone.receive(reject),null)
 assert.equal(status(sides.phone).state,'rejected')
 fails(()=>sides.phone.offer(),'pairing-rejected')

 // awaiting-reveal: the mac refuses before the phone's reveal arrives
 sides=start()
 const offer=sides.phone.offer()
 const answer=sides.mac.receive(offer)
 reject=sides.mac.reject()
 assert.equal(status(sides.mac).state,'rejected')
 assert.equal(sides.phone.receive(reject),null)
 assert.equal(status(sides.phone).state,'rejected')
 fails(()=>sides.phone.receive(answer),'pairing-rejected')

 sides=revealed()
 const code=sides.phone.checkCode()
 const phoneAccept=sides.phone.confirm(code)
 reject=sides.mac.reject()
 assert.equal(sides.phone.receive(reject),null)
 assert.equal(status(sides.phone).state,'rejected')
 fails(()=>sides.phone.take(),'pairing-rejected')
 // The phone's accept arrives after the mac had already refused.
 fails(()=>sides.mac.receive(phoneAccept),'pairing-rejected')

 sides=revealed()
 sides.mac.confirm(sides.mac.checkCode())
 reject=sides.mac.reject()
 assert.equal(sides.phone.receive(reject),null)
 assert.equal(status(sides.phone).state,'rejected')
 fails(()=>sides.mac.take(),'pairing-rejected')
})

test('refusing is refused after verification',()=>{
 const sides=paired()
 fails(()=>sides.mac.reject(),'pairing-verified')
 fails(()=>sides.phone.reject(),'pairing-verified')
 assert.equal(status(sides.mac).state,'verified')
 assert.equal(status(sides.phone).state,'verified')
})

test('an unbound mac is not ended by any phone reject',()=>{
 const {mac,invite}=start()
 const before=status(mac)
 // Three different phones, each with a real key and a valid signature over
 // the head of the invite.
 for(const key of [OTHER,keyPair(),PHONE]){
  const stranger=pairingHandshake({role:'phone',key,invite,now,ttlMs:TTL})
  const reject=stranger.reject()
  assert.equal(reject.step,'reject')
  assert.ok(same(reject.previous,headAfter(ZERO,invite)))
  // The signature is judged first.
  fails(()=>mac.receive({...reject,signature:flip(reject.signature,5)}),'bad-signature')
  fails(()=>mac.receive(reject),'unbound-peer')
  assert.deepEqual(status(mac),before)
 }
 // A rejection chained to some other invitation is refused as well.
 const otherMac=pairingHandshake({role:'mac',key:OTHER,pairingId:PAIRING,now,ttlMs:TTL})
 const outsider=pairingHandshake({role:'phone',key:FOURTH,invite:otherMac.invite(),now,ttlMs:TTL})
 fails(()=>mac.receive(outsider.reject()),'unbound-peer')
 assert.deepEqual(status(mac),before)
 // Nothing was polluted: an honest phone pairs as if no rejection had come.
 const phone=pairingHandshake({role:'phone',key:PHONE,invite,now,ttlMs:TTL})
 const answer=mac.receive(phone.offer())
 const reveal=phone.receive(answer)
 assert.equal(reveal.step,'reveal')
 assert.equal(mac.receive(reveal),null)
 const code=mac.checkCode()
 assert.equal(mac.receive(phone.confirm(code)),null)
 assert.equal(phone.receive(mac.confirm(code)),null)
 assert.equal(status(mac).state,'verified')
 assert.equal(mac.take().peerFingerprint,sha(PHONE.publicKey))
})

test('a reject from another phone is refused once the mac is bound',()=>{
 const sides=revealed()
 const before=status(sides.mac)
 // Another phone signs a rejection over each head of this handshake.
 for(const previous of Object.values(headsOf(sides))){
  const stranger=signed({...sides.offer,step:'reject',key:OTHER.publicKey,previous,
   commitment:pairingCommitment({protocol:PAIRING_PROTOCOL,pairing:PAIRING,role:'phone',
    key:OTHER.publicKey,nonce:Buffer.alloc(32,9)})},OTHER.privateKey)
  fails(()=>sides.mac.receive(stranger),'key-mismatch')
  // Naming the bound key without its signature is a signature failure.
  fails(()=>sides.mac.receive({...stranger,key:PHONE.publicKey}),'bad-signature')
  assert.deepEqual(status(sides.mac),before)
 }
 // The bound phone's own rejection counts, even when it was made before its
 // reveal reached the mac.
 const reject=sides.phone.reject()
 assert.ok(same(reject.previous,headsOf(sides).answer))
 assert.equal(sides.mac.receive(reject),null)
 assert.equal(status(sides.mac).state,'rejected')
})

test('a pinned phone may refuse before the mac has seen an offer',()=>{
 const mac=pairingHandshake({role:'mac',key:MAC,pairingId:PAIRING,peerKey:PHONE.publicKey,now,ttlMs:TTL})
 const phone=pairingHandshake({role:'phone',key:PHONE,invite:mac.invite(),now,ttlMs:TTL})
 assert.equal(mac.receive(phone.reject()),null)
 assert.equal(status(mac).state,'rejected')
 // A different phone still cannot.
 const mac2=pairingHandshake({role:'mac',key:MAC,pairingId:PAIRING,peerKey:PHONE.publicKey,now,ttlMs:TTL})
 const stranger=pairingHandshake({role:'phone',key:OTHER,invite:mac2.invite(),now,ttlMs:TTL})
 fails(()=>mac2.receive(stranger.reject()),'key-mismatch')
 assert.equal(status(mac2).state,'awaiting-offer')
})

test('a delayed reject from the bound peer ends a verified handshake before it is saved',()=>{
 const sides=revealed()
 const code=sides.mac.checkCode()
 assert.equal(sides.mac.receive(sides.phone.confirm(code)),null)
 const macAccept=sides.mac.confirm(code)
 assert.equal(status(sides.mac).state,'verified')
 // The phone confirms and then refuses, before the mac's accept reaches it.
 const reject=sides.phone.reject()
 assert.equal(sides.mac.receive(reject),null)
 assert.equal(status(sides.mac).state,'rejected')
 fails(()=>sides.mac.take(),'pairing-rejected')
 // Once taken, nothing can be undone here.
 const done=paired()
 assert.equal(done.mac.take().role,'mac')
 fails(()=>done.mac.receive(reject),'pairing-consumed')
 // A verified side still refuses everything but a refusal.
 const other=paired()
 fails(()=>other.mac.receive(other.phoneAccept),'pairing-verified')
 fails(()=>other.mac.receive(other.answer),'pairing-verified')
 const stranger=signed({...other.offer,step:'reject',key:OTHER.publicKey,previous:revealHead(other),
  commitment:pairingCommitment({protocol:PAIRING_PROTOCOL,pairing:PAIRING,role:'phone',key:OTHER.publicKey,nonce:Buffer.alloc(32,5)})},OTHER.privateKey)
 fails(()=>other.mac.receive(stranger),'key-mismatch')
 assert.equal(status(other.mac).state,'verified')
})

test('a reject is only accepted from the bound peer, signed, and in this chain',()=>{
 const sides=revealed()
 const before=status(sides.phone)
 // The other role is not the peer, even with a valid signature.
 const asPhone=signed({...sides.offer,role:'phone',step:'reject',previous:revealHead(sides)},PHONE.privateKey)
 fails(()=>sides.phone.receive(asPhone),'unexpected-role')
 assert.deepEqual(status(sides.phone),before)
 // Chained to no head of this handshake it is refused.
 const foreign=signed({...sides.invite,step:'reject',previous:Buffer.alloc(32,1)},MAC.privateKey)
 fails(()=>sides.phone.receive(foreign),'transcript-mismatch')
 assert.deepEqual(status(sides.phone),before)
 // The mac can refuse while its own answer is still in flight.
 const {mac:mac3,phone:phone3}=start()
 const answer=mac3.receive(phone3.offer())
 const reject=mac3.reject()
 assert.equal(reject.step,'reject')
 assert.equal(phone3.receive(reject),null)
 assert.equal(status(phone3).state,'rejected')
 fails(()=>phone3.receive(answer),'pairing-rejected')
})

test('a timeout at any step ends the handshake without trust',()=>{
 // [mac state, phone state, how far the exchange got]
 const rows=[
  ['awaiting-offer','new',()=>{}],
  ['awaiting-offer','awaiting-answer',(sides)=>{sides.offer=sides.phone.offer()}],
  ['awaiting-reveal','confirming',(sides)=>{
   sides.reveal=sides.phone.receive(sides.answer=sides.mac.receive(sides.offer=sides.phone.offer()))
  }],
  ['confirming','confirming',(sides)=>{
   sides.mac.receive(sides.reveal=sides.phone.receive(sides.answer=sides.mac.receive(sides.offer=sides.phone.offer())))
  }]
 ]
 for(const [macState,phoneState,advance] of rows){
  const sides=start()
  advance(sides)
  clock=1000+TTL-1
  assert.equal(sides.mac.status().state,macState)
  assert.equal(sides.phone.status().state,phoneState)
  clock=1000+TTL
  assert.equal(sides.mac.status().state,'expired')
  assert.equal(sides.phone.status().state,'expired')
  for(const side of [sides.mac,sides.phone]){
   fails(()=>side.take(),'pairing-expired')
   fails(()=>side.checkCode(),'pairing-expired')
   fails(()=>side.confirm('123456'),'pairing-expired')
   fails(()=>side.reject(),'pairing-expired')
  }
  // A message that arrives later cannot revive it.
  fails(()=>sides.mac.receive(sides.offer??sides.mac.invite()),'pairing-expired')
  assert.equal(status(sides.mac).state,'expired')
 }
})

test('an expired verification yields nothing',()=>{
 const sides=paired({phoneDelay:1})
 clock=1000+TTL
 fails(()=>sides.mac.take(),'pairing-expired')
 fails(()=>sides.mac.take(),'pairing-expired')
 // The phone is still inside its own window and learns nothing was saved.
 assert.equal(status(sides.phone).state,'verified')
 assert.equal(sides.phone.take().role,'phone')
})

test('each side expires on its own clock',()=>{
 const sides=revealed({phoneDelay:1})
 clock=1000+TTL-1
 assert.equal(status(sides.mac).state,'confirming')
 clock=1000+TTL
 assert.equal(status(sides.mac).state,'expired')
 // The phone started one millisecond later.
 assert.equal(status(sides.phone).state,'confirming')
 assert.equal(sides.phone.confirm(sides.phone.checkCode()).step,'accept')
})

test('a clock that goes backwards or breaks ends the handshake',()=>{
 let sides=start()
 clock=2000
 assert.equal(status(sides.mac).state,'awaiting-offer')
 clock=1999
 assert.equal(status(sides.mac).state,'expired')
 fails(()=>sides.mac.receive(sides.phone.offer()),'pairing-expired')

 let broken=1000
 sides=start()
 const mac=pairingHandshake({role:'mac',key:MAC,pairingId:PAIRING,now:()=>broken,ttlMs:TTL})
 broken=NaN
 assert.equal(mac.status().state,'expired')
 broken=Infinity
 assert.equal(mac.status().state,'expired')
})

test('a replayed message of an earlier step is refused',()=>{
 const {mac,phone}=start()
 const offer=phone.offer()
 fails(()=>phone.offer(),'pairing-awaiting-answer')
 const answer=mac.receive(offer)
 const reveal=phone.receive(answer)
 const before={mac:status(mac),phone:status(phone)}
 fails(()=>mac.receive(offer),'unexpected-step')
 fails(()=>phone.receive(answer),'unexpected-step')
 assert.deepEqual(status(mac),before.mac)
 assert.deepEqual(status(phone),before.phone)
 assert.equal(mac.receive(reveal),null)
 fails(()=>mac.receive(offer),'unexpected-step')
 fails(()=>mac.receive(reveal),'unexpected-step')
 const code=mac.checkCode()
 const phoneAccept=phone.confirm(code)
 assert.equal(mac.receive(phoneAccept),null)
 fails(()=>mac.receive(phoneAccept),'unexpected-step')
 const macAccept=mac.confirm(code)
 assert.equal(phone.receive(macAccept),null)
 fails(()=>phone.receive(macAccept),'pairing-verified')
 fails(()=>phone.receive(answer),'pairing-verified')
 fails(()=>phone.receive(offer),'pairing-verified')
})

test('a replayed transcript does not pair a new handshake',()=>{
 const old=paired()
 // Same pairing id, same keys, a new mac handshake: the invite carries a new
 // challenge, so every old message belongs to a transcript that no longer
 // exists.
 const mac=pairingHandshake({role:'mac',key:MAC,pairingId:PAIRING,now,ttlMs:TTL})
 fails(()=>mac.receive(old.offer),'transcript-mismatch')
 fails(()=>mac.receive(old.reveal),'unexpected-step')
 fails(()=>mac.receive(old.phoneAccept),'unexpected-step')
 const phone=pairingHandshake({role:'phone',key:PHONE,invite:mac.invite(),now,ttlMs:TTL})
 const offer=phone.offer()
 fails(()=>phone.receive(old.answer),'transcript-mismatch')
 fails(()=>phone.receive(old.macAccept),'unexpected-step')
 // A second live mac handshake with the same id cannot take over either.
 const twin=pairingHandshake({role:'mac',key:MAC,pairingId:PAIRING,now,ttlMs:TTL})
 fails(()=>twin.receive(offer),'transcript-mismatch')
 // The new pair is unaffected by any of it.
 const answer=mac.receive(offer)
 assert.equal(answer.step,'answer')
 assert.equal(phone.receive(answer).step,'reveal')
})

test('a replayed reject cannot close a handshake it does not belong to',()=>{
 const first=revealed()
 const reject=first.mac.reject()
 assert.equal(first.phone.receive(reject),null)
 fails(()=>first.phone.receive(reject),'pairing-rejected')
 assert.equal(status(first.phone).state,'rejected')
 const second=revealed()
 fails(()=>second.phone.receive(reject),'transcript-mismatch')
 assert.equal(status(second.phone).state,'confirming')
 // A reject made for the same invite is valid for that handshake only: a
 // phone created from the invite afterwards still accepts it.
 const {mac}=start()
 const early=mac.reject()
 assert.equal(status(mac).state,'rejected')
 const reopened=pairingHandshake({role:'phone',key:PHONE,invite:mac.invite(),now,ttlMs:TTL})
 assert.equal(reopened.receive(early),null)
 assert.equal(status(reopened).state,'rejected')
})

test('relabelling the role of a message is refused',()=>{
 const {mac,phone}=start()
 const offer=phone.offer()
 const before=status(mac)
 fails(()=>mac.receive({...offer,role:'mac'}),'bad-signature')
 fails(()=>mac.receive({...offer,role:'mac',key:MAC.publicKey}),'bad-signature')
 // Signed as "mac" by the phone's key: authentic, but the wrong role.
 fails(()=>mac.receive(signed({...offer,role:'mac'},PHONE.privateKey)),'unexpected-role')
 assert.deepEqual(status(mac),before)
 const answer=mac.receive(offer)
 const beforePhone=status(phone)
 fails(()=>phone.receive({...answer,role:'phone'}),'bad-signature')
 fails(()=>phone.receive(signed({...answer,role:'phone'},MAC.privateKey)),'unexpected-role')
 assert.deepEqual(status(phone),beforePhone)
})

test('the two sides cannot both be the mac or both the phone',()=>{
 const mac=pairingHandshake({role:'mac',key:MAC,pairingId:PAIRING,now,ttlMs:TTL})
 // A mac cannot start from an invite, a phone cannot create one.
 fails(()=>pairingHandshake({role:'mac',key:OTHER,pairingId:PAIRING,invite:mac.invite(),now,ttlMs:TTL}),'invalid-config')
 const phone=pairingHandshake({role:'phone',key:PHONE,invite:mac.invite(),now,ttlMs:TTL})
 fails(()=>phone.invite(),'unexpected-role')
 fails(()=>mac.offer(),'unexpected-role')
 // A second phone receiving a phone's offer refuses it.
 const second=pairingHandshake({role:'phone',key:OTHER,invite:mac.invite(),now,ttlMs:TTL})
 const offer=phone.offer()
 fails(()=>second.receive(offer),'unexpected-role')
 // A second mac receiving an offer chained to another mac's invite refuses it.
 const twin=pairingHandshake({role:'mac',key:OTHER,pairingId:PAIRING,now,ttlMs:TTL})
 fails(()=>twin.receive(offer),'transcript-mismatch')
 assert.equal(status(phone).state,'awaiting-answer')
 assert.equal(status(second).state,'new')
})

test('a device cannot pair with itself',()=>{
 const mac=pairingHandshake({role:'mac',key:MAC,pairingId:PAIRING,now,ttlMs:TTL})
 fails(()=>pairingHandshake({role:'phone',key:MAC,invite:mac.invite(),now,ttlMs:TTL}),'invalid-config')
 fails(()=>pairingHandshake({role:'mac',key:MAC,pairingId:PAIRING,peerKey:MAC.publicKey,now,ttlMs:TTL}),'invalid-config')
 // An offer that names the mac's own key as the phone is refused.
 const phone=pairingHandshake({role:'phone',key:PHONE,invite:mac.invite(),now,ttlMs:TTL})
 const offer=phone.offer()
 const selfOffer=signed({...offer,key:MAC.publicKey,commitment:pairingCommitment({
  protocol:PAIRING_PROTOCOL,pairing:PAIRING,role:'phone',key:MAC.publicKey,nonce:Buffer.alloc(32,7)})},MAC.privateKey)
 fails(()=>mac.receive(selfOffer),'key-mismatch')
 assert.equal(status(mac).state,'awaiting-offer')
})

test('a substituted phone key is refused when the mac pinned one',()=>{
 const mac=pairingHandshake({role:'mac',key:MAC,pairingId:PAIRING,peerKey:PHONE.publicKey,now,ttlMs:TTL})
 const honest=pairingHandshake({role:'phone',key:PHONE,invite:mac.invite(),now,ttlMs:TTL})
 const attacker=pairingHandshake({role:'phone',key:OTHER,invite:mac.invite(),now,ttlMs:TTL})
 const before=status(mac)
 fails(()=>mac.receive(attacker.offer()),'key-mismatch')
 assert.deepEqual(status(mac),before)
 fails(()=>pairingHandshake({role:'mac',key:MAC,pairingId:PAIRING,peerKey:Buffer.alloc(65),now,ttlMs:TTL}),'invalid-config')
 assert.equal(mac.receive(honest.offer()).step,'answer')
})

test('a substituted mac key is refused by the phone',()=>{
 const real=pairingHandshake({role:'mac',key:MAC,pairingId:PAIRING,now,ttlMs:TTL})
 const phone=pairingHandshake({role:'phone',key:PHONE,invite:real.invite(),now,ttlMs:TTL})
 const offer=phone.offer()
 // A fake mac never saw the offer, so it cannot answer inside the chain.
 const fake=pairingHandshake({role:'mac',key:OTHER,pairingId:PAIRING,now,ttlMs:TTL})
 fails(()=>phone.receive(fake.receive(offer)),'transcript-mismatch')
 // An answer over the right chain but signed by another key is another mac.
 const answer=real.receive(offer)
 const reSigned={...answer,key:OTHER.publicKey,
  signature:createSign('sha256').update(pairingSigningInput({...answer,key:OTHER.publicKey})).sign({key:OTHER.privateKey,dsaEncoding:'der'})}
 const before=status(phone)
 fails(()=>phone.receive(reSigned),'key-mismatch')
 assert.deepEqual(status(phone),before)
 assert.equal(phone.receive(answer).step,'reveal')
})

test('a relay holding one handshake with each side cannot make the codes agree',()=>{
 // The relay plays the phone towards the mac and the mac towards the phone,
 // with its own key in both. Each honest side sees a valid handshake, but
 // with different keys and challenges, so the codes differ.
 const mac=pairingHandshake({role:'mac',key:MAC,pairingId:PAIRING,now,ttlMs:TTL})
 const relayToMac=pairingHandshake({role:'phone',key:OTHER,invite:mac.invite(),now,ttlMs:TTL})
 const relayToPhone=pairingHandshake({role:'mac',key:OTHER,pairingId:PAIRING,now,ttlMs:TTL})
 const phone=pairingHandshake({role:'phone',key:PHONE,invite:relayToPhone.invite(),now,ttlMs:TTL})

 const revealToMac=relayToMac.receive(mac.receive(relayToMac.offer()))
 assert.equal(mac.receive(revealToMac),null)
 const macCode=mac.checkCode()

 const revealToPhone=phone.receive(relayToPhone.receive(phone.offer()))
 assert.equal(relayToPhone.receive(revealToPhone),null)
 const phoneCode=phone.checkCode()

 assert.notEqual(macCode,phoneCode)
 // The mac user reads the phone's code: it is refused and nothing is saved.
 fails(()=>mac.confirm(phoneCode),'code-mismatch')
 assert.equal(status(mac).state,'rejected')
 fails(()=>mac.take(),'pairing-rejected')
})

test('the six digits alone prove nothing',()=>{
 const sides=paired()
 const code=sides.code
 // The code is never sent.
 for(const message of [sides.invite,sides.offer,sides.answer,sides.reveal,sides.phoneAccept,sides.macAccept]){
  for(const name of Object.keys(message)){
   const value=message[name]
   if(value instanceof Uint8Array)assert.ok(!Buffer.from(value).includes(Buffer.from(code,'ascii')),message.step+'.'+name)
   else assert.ok(!String(value).includes(code),message.step+'.'+name)
  }
 }
 // It is not part of the identity.
 const identity=sides.mac.take()
 const printed=JSON.stringify(identity,(name,value)=>value instanceof Uint8Array?Buffer.from(value).toString('hex'):value)
 assert.ok(!printed.includes(code))
 // It cannot start or advance a handshake.
 const {mac,phone}=start()
 fails(()=>mac.confirm(code),'pairing-awaiting-offer')
 fails(()=>mac.take(),'pairing-awaiting-offer')
 const offer=phone.offer()
 const forged=signed({...offer,step:'accept',previous:sides.reveal.previous},PHONE.privateKey)
 fails(()=>mac.receive(forged),'unexpected-step')
 fails(()=>mac.receive({...forged,signature:Buffer.from(code+code,'ascii')}),'bad-signature')
 // The mac that never saw the phone's reveal is not moved by a code.
 fails(()=>mac.confirm(code),'pairing-awaiting-offer')
 assert.equal(status(mac).state,'awaiting-offer')
 assert.equal(status(phone).state,'awaiting-answer')
})

test('the configuration is checked before anything starts',()=>{
 const mac=pairingHandshake({role:'mac',key:MAC,pairingId:PAIRING,now,ttlMs:TTL})
 const invite=mac.invite()
 const wrongKey=keyPair()
 const cases=[
  [{},'invalid-config'],
  [{role:'server',key:MAC,pairingId:PAIRING},'invalid-config'],
  [{role:'mac',pairingId:PAIRING},'invalid-config'],
  [{role:'mac',key:{publicKey:MAC.publicKey},pairingId:PAIRING},'invalid-config'],
  [{role:'mac',key:{publicKey:MAC.publicKey,privateKey:MAC.privateKey,extra:1},pairingId:PAIRING},'invalid-config'],
  [{role:'mac',key:{publicKey:MAC.publicKey,privateKey:wrongKey.privateKey},pairingId:PAIRING},'invalid-config'],
  [{role:'mac',key:{publicKey:MAC.publicKey,privateKey:MAC.publicKey},pairingId:PAIRING},'invalid-config'],
  [{role:'mac',key:{publicKey:MAC.publicKey,privateKey:null},pairingId:PAIRING},'invalid-config'],
  [{role:'mac',key:{publicKey:MAC.publicKey.subarray(0,64),privateKey:MAC.privateKey},pairingId:PAIRING},'invalid-config'],
  [{role:'mac',key:{publicKey:Buffer.concat([Buffer.from([2]),MAC.publicKey.subarray(1)]),privateKey:MAC.privateKey},pairingId:PAIRING},'invalid-config'],
  [{role:'mac',key:{publicKey:Buffer.concat([Buffer.from([4]),Buffer.alloc(64)]),privateKey:MAC.privateKey},pairingId:PAIRING},'invalid-config'],
  [{role:'mac',key:MAC,pairingId:''},'invalid-config'],
  [{role:'mac',key:MAC,pairingId:'p'.repeat(129)},'invalid-config'],
  [{role:'mac',key:MAC,pairingId:'\uD800'},'invalid-config'],
  [{role:'mac',key:MAC,pairingId:42},'invalid-config'],
  [{role:'mac',key:MAC,pairingId:PAIRING,ttlMs:0},'invalid-config'],
  [{role:'mac',key:MAC,pairingId:PAIRING,ttlMs:-1},'invalid-config'],
  [{role:'mac',key:MAC,pairingId:PAIRING,ttlMs:1.5},'invalid-config'],
  [{role:'mac',key:MAC,pairingId:PAIRING,ttlMs:Number.MAX_SAFE_INTEGER},'invalid-config'],
  [{role:'mac',key:MAC,pairingId:PAIRING,now:'now'},'invalid-config'],
  [{role:'mac',key:MAC,pairingId:PAIRING,now:()=>NaN},'invalid-config'],
  [{role:'mac',key:MAC,pairingId:PAIRING,peerKey:'x'},'invalid-config'],
  [{role:'phone',key:PHONE},'invalid-config'],
  [{role:'phone',key:PHONE,pairingId:PAIRING,invite},'invalid-config'],
  [{role:'phone',key:PHONE,invite:null},'invalid-config'],
  [{role:'phone',key:PHONE,invite:{...invite,extra:1}},'invalid-config'],
  [{role:'phone',key:PHONE,invite:{protocol:invite.protocol,role:invite.role,step:invite.step}},'invalid-config'],
  [{role:'phone',key:PHONE,invite,peerKey:OTHER.publicKey},'invalid-config']
 ]
 for(const [config,code] of cases)fails(()=>pairingHandshake({now,ttlMs:TTL,...config}),code)
})

test('an invite for another protocol or role is refused',()=>{
 const mac=pairingHandshake({role:'mac',key:MAC,pairingId:PAIRING,now,ttlMs:TTL})
 const invite=mac.invite()
 for(const protocol of ['vcdirect-pairing/1','vcdirect-pairing/3']){
  const otherProtocol=signed({...invite,protocol},MAC.privateKey)
  fails(()=>pairingHandshake({role:'phone',key:PHONE,invite:otherProtocol,now,ttlMs:TTL}),'unsupported-protocol',protocol)
 }
 const otherRole=signed({...invite,role:'phone',key:PHONE.publicKey},PHONE.privateKey)
 fails(()=>pairingHandshake({role:'phone',key:PHONE,invite:otherRole,now,ttlMs:TTL}),'unexpected-role')
 // A phone is bound to the pairing id of its invite.
 const otherPairing=signed({...invite,pairing:'pairing-0002'},MAC.privateKey)
 const phone=pairingHandshake({role:'phone',key:PHONE,invite:otherPairing,now,ttlMs:TTL})
 assert.equal(phone.status().pairing,'pairing-0002')
 fails(()=>mac.receive(phone.offer()),'unknown-pairing')
})

test('messages of another protocol version are refused',()=>{
 const {mac,phone}=start()
 const offer=phone.offer()
 const before=status(mac)
 for(const protocol of ['vcdirect-pairing/1','vcdirect-pairing/3']){
  fails(()=>mac.receive(signed({...offer,protocol},PHONE.privateKey)),'unsupported-protocol',protocol)
 }
 assert.deepEqual(status(mac),before)
 assert.equal(mac.receive(offer).step,'answer')
})

test('the phone only starts from a message whose step is invite',()=>{
 // Messages of every other step, each validly signed by the side that sent it.
 const spare=start({mac:{key:OTHER},phone:{key:PHONE}})
 const offer=spare.phone.offer()
 const answer=spare.mac.receive(offer)
 const reveal=spare.phone.receive(answer)
 spare.mac.receive(reveal)
 const code=spare.mac.checkCode()
 const phoneAccept=spare.phone.confirm(code)
 spare.mac.receive(phoneAccept)
 const macAccept=spare.mac.confirm(code)
 const reject=signed({...spare.invite,step:'reject',previous:headAfter(ZERO,spare.invite)},OTHER.privateKey)
 const mac=pairingHandshake({role:'mac',key:MAC,pairingId:PAIRING,now,ttlMs:TTL})
 const invite=mac.invite()
 for(const message of [offer,answer,reveal,phoneAccept,macAccept,reject]){
  fails(()=>pairingHandshake({role:'phone',key:OTHER,invite:message,now,ttlMs:TTL}),'unexpected-step',message.step)
 }
 // A changed step under the old signature is a signature failure.
 fails(()=>pairingHandshake({role:'phone',key:OTHER,invite:{...invite,step:'reject'},now,ttlMs:TTL}),'bad-signature')
 // The mac was not touched: a phone started from the real invite pairs with it.
 const phone=pairingHandshake({role:'phone',key:OTHER,invite,now,ttlMs:TTL})
 assert.equal(status(phone).state,'new')
 const reply=mac.receive(phone.offer())
 const opening=phone.receive(reply)
 assert.equal(mac.receive(opening),null)
 const own=mac.checkCode()
 assert.equal(mac.receive(phone.confirm(own)),null)
 assert.equal(phone.receive(mac.confirm(own)),null)
 assert.equal(mac.take().peerFingerprint,sha(OTHER.publicKey))
})

test('messages for another pairing are refused',()=>{
 const {mac,phone}=start()
 const offer=phone.offer()
 const before=status(mac)
 fails(()=>mac.receive({...offer,pairing:'pairing-0002'}),'bad-signature')
 fails(()=>mac.receive(signed({...offer,pairing:'pairing-0002'},PHONE.privateKey)),'unknown-pairing')
 assert.deepEqual(status(mac),before)
 assert.equal(mac.receive(offer).step,'answer')
})

test('the pure helpers reject malformed input',()=>{
 const mac=pairingHandshake({role:'mac',key:MAC,pairingId:PAIRING,now,ttlMs:TTL})
 const invite=mac.invite()
 fails(()=>pairingSigningInput({...invite,key:Buffer.alloc(64)}),'invalid-message')
 fails(()=>pairingSigningInput(null),'invalid-message')
 fails(()=>pairingCommitment({protocol:PAIRING_PROTOCOL,pairing:PAIRING,role:'mac',key:MAC.publicKey}),'invalid-input')
 fails(()=>pairingCommitment({protocol:PAIRING_PROTOCOL,pairing:PAIRING,role:'mac',key:MAC.publicKey,nonce:Buffer.alloc(31)}),'invalid-input')
 fails(()=>pairingTranscript(Buffer.alloc(31),pairingSigningInput(invite)),'invalid-input')
 fails(()=>pairingTranscript(ZERO,Buffer.alloc(0)),'invalid-input')
 fails(()=>pairingTranscript(ZERO,Buffer.alloc((1<<20)+1)),'invalid-input')
 const material={protocol:PAIRING_PROTOCOL,pairing:PAIRING,macKey:MAC.publicKey,phoneKey:PHONE.publicKey,
  macCommitment:Buffer.alloc(32),phoneCommitment:Buffer.alloc(32),macNonce:Buffer.alloc(32),phoneNonce:Buffer.alloc(32),transcript:ZERO}
 assert.match(pairingCheckCode(material),/^[0-9]{6}$/)
 fails(()=>pairingCheckCode({...material,extra:1}),'invalid-input')
 fails(()=>pairingCheckCode({...material,macKey:PHONE.publicKey}),'invalid-input')
 fails(()=>pairingCheckCode({...material,transcript:Buffer.alloc(16)}),'invalid-input')
})

test('errors never contain the input',()=>{
 const marker='pairing-secret-marker'
 const mac=pairingHandshake({role:'mac',key:MAC,pairingId:marker,now,ttlMs:TTL})
 const phone=pairingHandshake({role:'phone',key:PHONE,invite:mac.invite(),now,ttlMs:TTL})
 const offer=phone.offer()
 failsQuietly(()=>mac.receive({...offer,key:OTHER.publicKey}),'bad-signature',marker)
 failsQuietly(()=>mac.receive({...offer,previous:flip(offer.previous,0)}),'bad-signature',marker)
 failsQuietly(()=>mac.receive({...offer,signature:flip(offer.signature,5)}),'bad-signature',marker)
 failsQuietly(()=>mac.receive({...offer,pairing:marker+'-x'}),'bad-signature',marker)
 failsQuietly(()=>mac.receive(signed({...offer,pairing:'other'},PHONE.privateKey)),'unknown-pairing',marker)
 failsQuietly(()=>mac.receive({...offer,role:'mac'}),'bad-signature',marker)
 failsQuietly(()=>mac.receive({...offer,step:'reject'}),'bad-signature',marker)
 failsQuietly(()=>mac.receive({...offer,signature:Buffer.alloc(8)}),'bad-signature',marker)
})

test('the module stays in memory: no transport and no storage',()=>{
 const source=readFileSync(new URL('../direct/pairing.js',import.meta.url),'utf8')
 const code=source.replace(/\/\/.*$/gm,'')
 for(const name of ['fs','net','http','https','dgram','tls','child_process','worker_threads','dns','process']){
  assert.ok(!code.includes('node:'+name),name)
  assert.ok(!new RegExp('\\b'+name+'\\s*\\(').test(code),name)
 }
 assert.ok(!/\bfetch\s*\(/.test(code))
 assert.ok(!/\b(writeFile|appendFile|createWriteStream|save|persist|listen|connect)\s*\(/i.test(code))
})
