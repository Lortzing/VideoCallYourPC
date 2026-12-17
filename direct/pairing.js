import {KeyObject,createHash,createPublicKey,createSign,randomBytes,timingSafeEqual,verify} from 'node:crypto'

// First-pairing handshake, in memory only (P04 reference). Two sides, "mac"
// and "phone", exchange public keys and fresh challenges, each confirms a
// six-digit code derived from the whole handshake, and only then is a pending
// identity returned for the caller to save. Nothing is written anywhere and
// no transport is touched: every method takes or returns plain message
// objects and the caller moves them between the two sides.
//
// The six-digit code is a comparison token, never a credential. It is shown
// to the local user, it is never put in a message, it is not part of any key
// or identity, and knowing it proves nothing without the signed handshake.
//
// Message order
//   0. invite  mac -> phone, out of band (QR or paste). Binds the pairing id,
//               the mac key and the mac challenge commitment. The phone only
//               starts from a message whose step is "invite".
//   1. offer   phone -> mac. Phone key and phone challenge commitment.
//   2. answer  mac -> phone. Reveals the mac challenge.
//   3. reveal  phone -> mac. Reveals the phone challenge.
//   4. accept  phone -> mac and mac -> phone. Each side's explicit local
//               confirmation, signed over the head after the reveal.
//      reject  either direction, at any time before the identity is taken:
//               a refusal that arrives after verification still counts, so a
//               side that confirms and then refuses is never saved.
// receive() answers an offer with the answer and an answer with the reveal;
// confirm() returns the accept to send; reject() returns the reject to send.
//
// Commit then reveal. Each side commits to its 32-byte challenge before it
// sees the other's challenge: the mac commits in the invite, the phone in the
// offer. The code depends on both challenges, so the side that reveals last
// cannot try challenges until a code of its choosing appears.
//
// Byte contract. Integers are big-endian, fields are concatenated in a fixed
// order with no separators, and every field carries its own byte length, so
// no two field splits produce the same bytes:
//   field(v) = uint32be(byteLength(v)) || v
// A message is a plain object with exactly these own fields:
//   protocol   string, must equal PAIRING_PROTOCOL
//   role       "mac" or "phone": the side that signed
//   step       "invite" | "offer" | "answer" | "reveal" | "accept" | "reject"
//   pairing    string, the pairing id this handshake is bound to
//   key        65-byte X9.63 uncompressed P-256 public key of the signer
//   commitment 32-byte challenge commitment of the signer
//   nonce      32-byte challenge, only in "answer" (mac) and "reveal" (phone)
//   previous   32-byte transcript hash, see below
//   signature  ECDSA P-256 with SHA-256 over the signing input, DER encoded
// Signing input:
//   field("vcdirect-pair/2")  fixed ASCII domain tag
//   field(protocol)           UTF-8
//   field(pairing)            UTF-8
//   field(role)               ASCII
//   field(step)               ASCII
//   field(key)                65 bytes
//   field(commitment)         32 bytes
//   field(nonce)              32 bytes, only in "answer" and "reveal"
//   field(previous)           32 bytes
// The signature is verified with the key named by the message, so the role
// is authenticated by the key and cannot be relabelled.
// Commitment:
//   sha256(field("vcdirect-pair-commit/2") || field(protocol) || field(pairing)
//          || field(role) || field(key) || field(nonce))
// Transcript: head0 is 32 zero bytes and
//   head(n+1) = sha256(field(head(n)) || field(signing input))
// The chain covers the canonical signing input of every earlier message and
// never its signature bytes. ECDSA signatures are randomized: the signer can
// make many valid signatures for one input. If the signature bytes were
// chained, the phone, which signs the reveal last, could re-sign it until the
// code came out as it wanted. Every signature is still verified on its own
// message, where it authenticates that message's content and the head it is
// chained to, so nothing in the chain can be changed.
// What "previous" must be:
//   offer, answer, reveal  the receiver's current head.
//   accept                 exactly the head after the reveal, the same value
//                          on both sides. An accept does not extend the
//                          chain, so both accepts carry that one head and
//                          may cross when both users confirm at once. An
//                          accept signed over any earlier head is refused.
//   reject                 any head the receiver has held so far: the
//                          sender's own last message may still be in flight
//                          and a refusal must not be lost. A sender chains
//                          its reject to the last message it received, or to
//                          the invite when it received none.
// A reject only counts when it is signed by the peer this handshake is bound
// to, and the signature is checked first. The mac is bound to no phone until
// it has seen an offer (or peerKey pinned one), so until then it refuses
// every reject: anyone who saw the invite can sign one. A reject ends the
// handshake in every state up to and including verified. Once the identity
// is taken the handshake is over and nothing can be undone here.
// Check code:
//   sha256(field("vcdirect-pair-check/2") || field(protocol) || field(pairing)
//          || field("mac") || field(macKey) || field("phone") || field(phoneKey)
//          || field(macCommitment) || field(phoneCommitment)
//          || field(macNonce) || field(phoneNonce) || field(head after "reveal"))
// The first four bytes as a uint32be, modulo 1000000, zero padded to six
// decimal digits. Both sides compute it from their own state; it is equal
// only if both saw the same keys, challenges, pairing id and messages.
//
// Version 2 differs from version 1 in the transcript: the signature bytes are
// no longer chained. Messages of another protocol are refused.
//
// Every failure is a fixed error that never contains the input. The pairing
// id must be fresh for every handshake: a new handshake with a reused id is
// still safe because the invite carries a new challenge, but two live
// handshakes must never share an id. The caller decides what to do with the
// pending identity; this module never answers a call or saves anything.
export const PAIRING_PROTOCOL='vcdirect-pairing/2'
const SIGN_LABEL='vcdirect-pair/2'
const COMMIT_LABEL='vcdirect-pair-commit/2'
const CHECK_LABEL='vcdirect-pair-check/2'
const ROLES=['mac','phone']
const BASE_FIELDS=['protocol','role','step','pairing','key','commitment','previous','signature']
const STEP_FIELDS={
 invite:BASE_FIELDS,
 offer:BASE_FIELDS,
 answer:[...BASE_FIELDS,'nonce'],
 reveal:[...BASE_FIELDS,'nonce'],
 accept:BASE_FIELDS,
 reject:BASE_FIELDS
}
const CHECK_FIELDS=['protocol','pairing','macKey','phoneKey','macCommitment','phoneCommitment','macNonce','phoneNonce','transcript']
const MAX_ID_BYTES=128
const MAX_PROTOCOL_BYTES=64
const NONCE_BYTES=32
const MIN_SIGNATURE_BYTES=8
const MAX_SIGNATURE_BYTES=72
const DEFAULT_TTL_MS=120000
const ZERO=Buffer.alloc(NONCE_BYTES)
// SubjectPublicKeyInfo prefix of id-ecPublicKey / secp256r1 with an
// uncompressed point, so the remaining 65 bytes are the X9.63 key itself.
const SPKI_PREFIX=Buffer.from('3059301306072a8648ce3d020106082a8648ce3d030107034200','hex')
const terminal=new Set(['expired','rejected','consumed'])

function fail(code){
 const error=new Error('pairing: '+code)
 error.code=code
 throw error
}

function isPlainObject(value){
 if(value===null||typeof value!=='object'||Array.isArray(value))return false
 const proto=Object.getPrototypeOf(value)
 return proto===Object.prototype||proto===null
}

function hasExactFields(value,fields){
 return Object.keys(value).length===fields.length&&Object.getOwnPropertySymbols(value).length===0&&
  fields.every(name=>Object.hasOwn(value,name))
}

// Well-formed Unicode only, so the UTF-8 encoding is one to one.
function isId(value){
 return typeof value==='string'&&value.length>0&&value.isWellFormed()&&Buffer.byteLength(value,'utf8')<=MAX_ID_BYTES
}

function isBytes(value,min,max){
 return value instanceof Uint8Array&&value.length>=min&&value.length<=max
}

function keyBytes(value,code='invalid-config'){
 if(!isBytes(value,65,65)||value[0]!==0x04)fail(code)
 return Buffer.from(value)
}

// The key must be a point on P-256: loading it and exporting it again must
// give back exactly the same bytes.
function loadKey(value,code='invalid-config'){
 const der=Buffer.concat([SPKI_PREFIX,keyBytes(value,code)])
 let loaded
 try{loaded=createPublicKey({key:der,format:'der',type:'spki'})}catch{fail(code)}
 if(loaded.asymmetricKeyType!=='ec'||loaded.asymmetricKeyDetails?.namedCurve!=='prime256v1'||
    !loaded.export({format:'der',type:'spki'}).equals(der))fail(code)
 return loaded
}

function fingerprint(key){
 return createHash('sha256').update(key).digest('hex')
}

function field(value){
 const data=Buffer.isBuffer(value)?value:Buffer.from(value,'utf8')
 const out=Buffer.allocUnsafe(4+data.length)
 out.writeUInt32BE(data.length,0)
 data.copy(out,4)
 return out
}

// Structural check of a message. Every byte field is copied, so the caller
// cannot change a message after it was handed over.
function read(message,code='invalid-message'){
 if(!isPlainObject(message)||typeof message.step!=='string'||!Object.hasOwn(STEP_FIELDS,message.step)||
    !hasExactFields(message,STEP_FIELDS[message.step]))fail(code)
 const hasNonce=Object.hasOwn(message,'nonce')
 if(!isId(message.protocol)||Buffer.byteLength(message.protocol,'utf8')>MAX_PROTOCOL_BYTES||
    !isId(message.pairing)||!ROLES.includes(message.role)||
    !isBytes(message.key,65,65)||message.key[0]!==0x04||
    !isBytes(message.commitment,NONCE_BYTES,NONCE_BYTES)||
    !isBytes(message.previous,NONCE_BYTES,NONCE_BYTES)||
    !isBytes(message.signature,MIN_SIGNATURE_BYTES,MAX_SIGNATURE_BYTES)||
    (hasNonce&&!isBytes(message.nonce,NONCE_BYTES,NONCE_BYTES)))fail(code)
 // Same field order as the messages this module creates.
 const parts={
  protocol:message.protocol,role:message.role,step:message.step,pairing:message.pairing,
  key:Buffer.from(message.key),commitment:Buffer.from(message.commitment)
 }
 if(hasNonce)parts.nonce=Buffer.from(message.nonce)
 parts.previous=Buffer.from(message.previous)
 parts.signature=Buffer.from(message.signature)
 return parts
}

// The canonical bytes of a message: everything except its signature.
function encode(parts){
 const chunks=[field(SIGN_LABEL),field(parts.protocol),field(parts.pairing),field(parts.role),
  field(parts.step),field(parts.key),field(parts.commitment)]
 if(parts.nonce)chunks.push(field(parts.nonce))
 chunks.push(field(parts.previous))
 return Buffer.concat(chunks)
}

// The exact bytes a sender signs for a well-formed message.
export function pairingSigningInput(message){
 return encode(read(message))
}

function checkParts(input,fields){
 if(!isPlainObject(input)||!hasExactFields(input,fields))return false
 return fields.every(name=>{
  const value=input[name]
  if(name==='protocol')return isId(value)&&Buffer.byteLength(value,'utf8')<=MAX_PROTOCOL_BYTES
  if(name==='pairing'||name==='role')return isId(value)
  if(name==='key'||name==='macKey'||name==='phoneKey')return isBytes(value,65,65)&&value[0]===0x04
  return isBytes(value,NONCE_BYTES,NONCE_BYTES)
 })
}

function inputParts(input,fields){
 if(!checkParts(input,fields))fail('invalid-input')
 const parts={}
 for(const name of fields)parts[name]=Buffer.isBuffer(input[name])?input[name]:Buffer.from(input[name])
 return parts
}

// Challenge commitment of one side, bound to the handshake it belongs to.
export function pairingCommitment(input){
 const parts=inputParts(input,['protocol','pairing','role','key','nonce'])
 return createHash('sha256').update(Buffer.concat([field(COMMIT_LABEL),field(parts.protocol),
  field(parts.pairing),field(parts.role),field(parts.key),field(parts.nonce)])).digest()
}

// Transcript hash after one message, over its canonical signing input only.
// Two valid signatures of the same input give the same hash.
export function pairingTranscript(previous,input){
 if(!isBytes(previous,NONCE_BYTES,NONCE_BYTES)||!isBytes(input,1,1<<20))fail('invalid-input')
 return createHash('sha256').update(Buffer.concat([field(Buffer.from(previous)),
  field(Buffer.from(input))])).digest()
}

// Six-digit code over the complete handshake content. This is a pure
// derivation for display and comparison, not a key.
export function pairingCheckCode(input){
 const parts=inputParts(input,CHECK_FIELDS)
 if(parts.macKey.equals(parts.phoneKey))fail('invalid-input')
 const digest=createHash('sha256').update(Buffer.concat([field(CHECK_LABEL),field(parts.protocol),
  field(parts.pairing),field('mac'),field(parts.macKey),field('phone'),field(parts.phoneKey),
  field(parts.macCommitment),field(parts.phoneCommitment),field(parts.macNonce),field(parts.phoneNonce),
  field(parts.transcript)])).digest()
 return String(digest.readUInt32BE(0)%1000000).padStart(6,'0')
}

function loadOwnKey(key){
 if(!isPlainObject(key)||!hasExactFields(key,['publicKey','privateKey']))fail('invalid-config')
 const publicKey=keyBytes(key.publicKey)
 loadKey(publicKey)
 const privateKey=key.privateKey
 if(!(privateKey instanceof KeyObject)||privateKey.type!=='private'||privateKey.asymmetricKeyType!=='ec'||
    privateKey.asymmetricKeyDetails?.namedCurve!=='prime256v1')fail('invalid-config')
 let derived
 try{derived=createPublicKey(privateKey).export({format:'der',type:'spki'})}catch{fail('invalid-config')}
 if(!derived.equals(Buffer.concat([SPKI_PREFIX,publicKey])))fail('invalid-config')
 return {publicKey,privateKey,fingerprint:fingerprint(publicKey)}
}

// role "mac": create the invite, then wait for an offer. The mac learns the
// phone key from the offer unless peerKey pins it, and it is bound to no
// phone until then.
// role "phone": start from a verified invite, then send the offer.
// key is {publicKey, privateKey}: the 65-byte X9.63 key and the matching
// P-256 KeyObject. Returns the next message to send, or null when there is
// none. States: new, awaiting-offer, awaiting-answer, awaiting-reveal,
// confirming, awaiting-accept, verified, consumed, rejected, expired.
export function pairingHandshake({role,key,pairingId,invite,peerKey,now=Date.now,ttlMs=DEFAULT_TTL_MS}={}){
 if(role!=='mac'&&role!=='phone')fail('invalid-config')
 if(typeof now!=='function'||!Number.isSafeInteger(ttlMs)||ttlMs<=0)fail('invalid-config')
 const own=loadOwnKey(key)
 const created=now()
 const expiresAt=created+ttlMs
 if(!Number.isFinite(created)||!Number.isSafeInteger(expiresAt))fail('invalid-config')
 const pinned=peerKey===undefined?null:keyBytes(peerKey)
 if(pinned){loadKey(pinned);if(pinned.equals(own.publicKey))fail('invalid-config')}
 const peerRole=role==='mac'?'phone':'mac'
 // Set once the pairing id and the challenge exist, in the branch below.
 let commitment=null
 let state
 let pairing
 // The transcript head. Only invite, offer, answer and reveal extend it.
 let head=ZERO
 // The head after the reveal: the one head both accepts are signed over.
 let confirmHead=null
 let peer=null
 let ownNonce=null
 let peerNonce=null
 let code=null
 let confirmed=false
 let accepted=false
 let lastSeen=created
 let invitation=null
 // Head after the last message received from the peer, or after the invite.
 let ackHead=ZERO
 // Every head this side has held, oldest first.
 const heads=[]

 function sign(step,previous,nonce){
  const message={protocol:PAIRING_PROTOCOL,role,step,pairing,key:Buffer.from(own.publicKey),
   commitment:Buffer.from(commitment)}
  if(nonce)message.nonce=Buffer.from(nonce)
  message.previous=Buffer.from(previous)
  message.signature=createSign('sha256').update(encode(message)).sign({key:own.privateKey,dsaEncoding:'der'})
  return Object.freeze(message)
 }
 // A message that extends the chain.
 function send(step,nonce){
  const message=sign(step,head,nonce)
  head=pairingTranscript(head,encode(message))
  heads.push(head)
  return message
 }
 function finish(next){
  state=next
  ownNonce=peerNonce=code=null
  confirmed=accepted=false
 }
 // Terminal states stay terminal. A clock that goes backwards or returns a
 // non-number ends the handshake; it is never resumed.
 function live(){
  const at=now()
  if(terminal.has(state))return state
  if(!Number.isFinite(at)||at<lastSeen||at>=expiresAt)finish('expired')
  else lastSeen=at
  return state
 }
 function derive(){
  const isMac=role==='mac'
  return pairingCheckCode({
   protocol:PAIRING_PROTOCOL,pairing,
   macKey:isMac?own.publicKey:peer.key,phoneKey:isMac?peer.key:own.publicKey,
   macCommitment:isMac?commitment:peer.commitment,phoneCommitment:isMac?peer.commitment:commitment,
   macNonce:isMac?ownNonce:peerNonce,phoneNonce:isMac?peerNonce:ownNonce,
   transcript:confirmHead
  })
 }

 if(role==='mac'){
  if(invite!==undefined||!isId(pairingId))fail('invalid-config')
  pairing=pairingId
  ownNonce=randomBytes(NONCE_BYTES)
  commitment=pairingCommitment({protocol:PAIRING_PROTOCOL,pairing,role,key:own.publicKey,nonce:ownNonce})
  state='awaiting-offer'
  invitation=send('invite',null)
  ackHead=head
 }else{
  if(pairingId!==undefined)fail('invalid-config')
  const parts=read(invite,'invalid-config')
  let signer
  try{signer=loadKey(parts.key)}catch{fail('invalid-config')}
  let authentic=false
  try{authentic=verify('sha256',encode(parts),signer,parts.signature)}catch{authentic=false}
  if(!authentic)fail('bad-signature')
  if(parts.step!=='invite')fail('unexpected-step')
  if(parts.protocol!==PAIRING_PROTOCOL)fail('unsupported-protocol')
  if(parts.role!=='mac')fail('unexpected-role')
  if(!parts.previous.equals(ZERO))fail('transcript-mismatch')
  if(parts.key.equals(own.publicKey))fail('invalid-config')
  if(pinned&&!pinned.equals(parts.key))fail('invalid-config')
  pairing=parts.pairing
  peer={key:parts.key,commitment:parts.commitment,fingerprint:fingerprint(parts.key)}
  ownNonce=randomBytes(NONCE_BYTES)
  commitment=pairingCommitment({protocol:PAIRING_PROTOCOL,pairing,role,key:own.publicKey,nonce:ownNonce})
  head=pairingTranscript(ZERO,encode(parts))
  heads.push(head)
  ackHead=head
  state='new'
 }

 function offer(){
  if(role!=='phone')fail('unexpected-role')
  const current=live()
  if(current!=='new')fail('pairing-'+current)
  state='awaiting-answer'
  return send('offer',null)
 }

 function receive(message){
  const current=live()
  if(terminal.has(current))fail('pairing-'+current)
  const parts=read(message)
  let signer
  try{signer=loadKey(parts.key)}catch{fail('invalid-message')}
  // node:crypto verifies ECDSA signatures in DER form unless told otherwise.
  // Every message is verified on its own, before anything else is judged.
  let authentic=false
  try{authentic=verify('sha256',encode(parts),signer,parts.signature)}catch{authentic=false}
  if(!authentic)fail('bad-signature')
  // A verified handshake only still listens for a refusal.
  if(current==='verified'&&parts.step!=='reject')fail('pairing-verified')
  if(parts.protocol!==PAIRING_PROTOCOL)fail('unsupported-protocol')
  if(parts.pairing!==pairing)fail('unknown-pairing')
  if(parts.role!==peerRole)fail('unexpected-role')
  // The step this state waits for. A reject may arrive in any live state.
  const expected=current==='awaiting-offer'?'offer':current==='awaiting-reveal'?'reveal':
   current==='awaiting-answer'?'answer':current==='confirming'||current==='awaiting-accept'?'accept':'reject'
  if(parts.step!=='reject'&&parts.step!==expected)fail('unexpected-step')
  // The sender must be the peer this handshake is bound to. A refusal from
  // anyone else, including a phone the mac has not seen yet, does not count.
  const expectedKey=peer?peer.key:pinned
  if(parts.step==='reject'&&!expectedKey)fail('unbound-peer')
  if(parts.key.equals(own.publicKey))fail('key-mismatch')
  if(expectedKey&&!expectedKey.equals(parts.key))fail('key-mismatch')
  if(parts.step==='accept'){
   if(accepted)fail('unexpected-step')
   if(!confirmHead.equals(parts.previous))fail('transcript-mismatch')
  }else if(parts.step==='reject'){
   if(!heads.some(value=>value.equals(parts.previous)))fail('transcript-mismatch')
  }else if(!head.equals(parts.previous))fail('transcript-mismatch')
  if(peer&&!peer.commitment.equals(parts.commitment))fail('commitment-mismatch')
  // A revealed challenge must open the commitment made before the other side
  // revealed. Checked before any state change.
  if(parts.nonce&&!pairingCommitment({protocol:PAIRING_PROTOCOL,pairing,role:parts.role,key:parts.key,nonce:parts.nonce})
     .equals(peer.commitment))fail('commitment-mismatch')
  // Nothing above changes the handshake. From here on the message is valid.
  if(parts.step==='reject'){
   finish('rejected')
   return null
  }
  // An accept confirms the head after the reveal; it is not chained further,
  // so the peer's accept is signed over that same head whenever it is made.
  if(parts.step==='accept'){
   accepted=true
   if(confirmed)state='verified'
   return null
  }
  head=pairingTranscript(head,encode(parts))
  heads.push(head)
  ackHead=head
  if(parts.step==='offer'){
   peer={key:parts.key,commitment:parts.commitment,fingerprint:fingerprint(parts.key)}
   state='awaiting-reveal'
   return send('answer',ownNonce)
  }
  if(parts.step==='answer'){
   peerNonce=parts.nonce
   // The code covers the transcript including this side's own reveal, so
   // the reveal is part of the chain before the code is taken.
   const reveal=send('reveal',ownNonce)
   confirmHead=head
   code=derive()
   state='confirming'
   return reveal
  }
  peerNonce=parts.nonce
  confirmHead=head
  code=derive()
  state='confirming'
  return null
 }

 function checkCode(){
  const current=live()
  if(current!=='confirming'&&current!=='awaiting-accept'&&current!=='verified')fail('pairing-'+current)
  return code
 }

 // The local user's explicit decision, signed over the head after the
 // reveal. A wrong code ends the handshake; it is not retried, so the six
 // digits cannot be guessed.
 function confirm(entered){
  const current=live()
  if(current!=='confirming')fail('pairing-'+current)
  if(typeof entered!=='string'||!/^[0-9]{6}$/.test(entered))fail('invalid-code')
  if(!timingSafeEqual(Buffer.from(entered,'ascii'),Buffer.from(code,'ascii'))){
   finish('rejected')
   fail('code-mismatch')
  }
  confirmed=true
  state=accepted?'verified':'awaiting-accept'
  return sign('accept',confirmHead,null)
 }

 // The local user's refusal, chained to the last message received so the
 // peer can verify it while a message of this side is still in flight.
 function reject(){
  const current=live()
  if(terminal.has(current)||current==='verified')fail('pairing-'+current)
  const message=sign('reject',ackHead,null)
  finish('rejected')
  return message
 }

 // The identity to save, once and only once, after both sides confirmed,
  // the handshake is still inside its lifetime and nothing was consumed.
 function take(){
  const current=live()
  if(current!=='verified')fail('pairing-'+current)
  const identity=Object.freeze({
   protocol:PAIRING_PROTOCOL,role,pairing,
   peerKey:new Uint8Array(peer.key),peerFingerprint:peer.fingerprint,
   macFingerprint:role==='mac'?own.fingerprint:peer.fingerprint,
   phoneFingerprint:role==='phone'?own.fingerprint:peer.fingerprint,
   verifiedAt:lastSeen
  })
  finish('consumed')
  return identity
 }

 function status(){
  const current=live()
  return Object.freeze({state:current,role,pairing,expiresAt})
 }

 return Object.freeze({
  protocol:PAIRING_PROTOCOL,
  role,
  invite:()=>{if(role!=='mac')fail('unexpected-role');return invitation},
  offer,
  receive,
  checkCode,
  confirm,
  reject,
  take,
  status
 })
}
