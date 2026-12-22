import {createHash,createPublicKey,verify} from 'node:crypto'
import {TextDecoder} from 'node:util'
import {signalingSession} from './session.js'

// Signed signaling adapter for one paired call (N03). The caller passes the
// two trusted public keys from its own configuration; the identity of a
// message is the key that signed it, never a field inside the message.
// Nothing is persisted and no network is touched.
//
// Envelope: a plain object with exactly these own fields.
//   protocol   string, must equal PROTOCOL
//   role       "mac" or "phone": which of the two keys signed
//   session    string, must equal the bound session id
//   expiresAt  integer milliseconds, must equal the bound expiry
//   signature  Uint8Array, ECDSA P-256 with SHA-256, DER encoded
//   message    Uint8Array, the raw bytes of a UTF-8 JSON signaling message
//
// Encoding of the signed bytes. All integers are big-endian, fields are
// concatenated in this fixed order with no separators, and every variable
// field carries its own byte length so no two field splits can collide:
//   field(v) = uint32be(byteLength(v)) || v
//   input = field("vcdirect-sig/1")   fixed ASCII domain tag
//        || field(protocol)            envelope protocol, UTF-8
//        || field(role)                "mac" or "phone", ASCII
//        || field(sha256(macKey))      32 bytes over the 65-byte X9.63 key
//        || field(sha256(phoneKey))    32 bytes over the 65-byte X9.63 key
//        || field(session)             session id, UTF-8
//        || uint64be(expiresAt)        expiry in milliseconds
//        || field(message)             raw message bytes exactly as sent
// Public keys are X9.63 uncompressed points: 0x04 || X(32) || Y(32), on
// P-256. The session identity of a role is the hex of its sha256 fingerprint.
//
// Every failure is a fixed error that never contains the input. A message is
// verified before anything else happens, so a bad signature cannot change the
// session. Errors raised by signalingSession are passed through unchanged.
export const PROTOCOL='vcdirect/1'
const LABEL='vcdirect-sig/1'
const MAX_ID_BYTES=128
const MAX_PROTOCOL_BYTES=64
const MAX_MESSAGE_BYTES=131072
const MIN_SIGNATURE_BYTES=8
const MAX_SIGNATURE_BYTES=72
const ROLES=['mac','phone']
const ENVELOPE_FIELDS=['protocol','role','session','expiresAt','signature','message']
// SubjectPublicKeyInfo prefix of id-ecPublicKey / secp256r1 with an
// uncompressed point, so the remaining 65 bytes are the X9.63 key itself.
const SPKI_PREFIX=Buffer.from('3059301306072a8648ce3d020106082a8648ce3d030107034200','hex')
const decoder=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true})

function fail(code){
 const error=new Error('signed-session: '+code)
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
  fields.every(key=>Object.hasOwn(value,key))
}

// Well-formed Unicode only, so the UTF-8 encoding is one to one.
function isId(value){
 return typeof value==='string'&&value.length>0&&value.isWellFormed()&&Buffer.byteLength(value,'utf8')<=MAX_ID_BYTES
}

function isBytes(value,min,max){
 return value instanceof Uint8Array&&value.length>=min&&value.length<=max
}

function keyBytes(value){
 if(!isBytes(value,65,65)||value[0]!==0x04)fail('invalid-config')
 return Buffer.from(value)
}

function fingerprint(key){
 return createHash('sha256').update(keyBytes(key)).digest()
}

function loadKey(key){
 const der=Buffer.concat([SPKI_PREFIX,keyBytes(key)])
 let loaded
 try{loaded=createPublicKey({key:der,format:'der',type:'spki'})}catch{fail('invalid-config')}
 if(loaded.asymmetricKeyType!=='ec'||loaded.asymmetricKeyDetails?.namedCurve!=='prime256v1'||
    !loaded.export({format:'der',type:'spki'}).equals(der))fail('invalid-config')
 return loaded
}

export function validateDeviceKey(key){loadKey(key)}

function checked({protocol,role,session,expiresAt,message}){
 if(!isId(protocol)||Buffer.byteLength(protocol,'utf8')>MAX_PROTOCOL_BYTES)fail('invalid-envelope')
 if(typeof role!=='string')fail('invalid-envelope')
 if(!ROLES.includes(role))fail('invalid-role')
 if(!isId(session))fail('invalid-envelope')
 if(!Number.isSafeInteger(expiresAt)||expiresAt<0)fail('invalid-envelope')
 if(!isBytes(message,1,MAX_MESSAGE_BYTES))fail('invalid-envelope')
 return {protocol,role,session,expiresAt,message:Buffer.from(message)}
}

function envelopeParts(envelope){
 if(!isPlainObject(envelope)||!hasExactFields(envelope,ENVELOPE_FIELDS))fail('invalid-envelope')
 const parts=checked(envelope)
 if(!isBytes(envelope.signature,MIN_SIGNATURE_BYTES,MAX_SIGNATURE_BYTES))fail('invalid-envelope')
 return {...parts,signature:Buffer.from(envelope.signature)}
}

function field(value){
 const data=Buffer.isBuffer(value)?value:Buffer.from(value,'utf8')
 const out=Buffer.allocUnsafe(4+data.length)
 out.writeUInt32BE(data.length,0)
 data.copy(out,4)
 return out
}

function encode({protocol,role,macFingerprint,phoneFingerprint,session,expiresAt,message}){
 const expiry=Buffer.alloc(8)
 expiry.writeBigUInt64BE(BigInt(expiresAt))
 return Buffer.concat([field(LABEL),field(protocol),field(role),field(macFingerprint),
  field(phoneFingerprint),field(session),expiry,field(message)])
}

// The exact bytes a sender signs. Takes the same key and envelope values the
// verifier uses, so both sides cannot drift apart.
export function signingInput({protocol=PROTOCOL,role,macKey,phoneKey,session,expiresAt,message}={}){
 const parts=checked({protocol,role,session,expiresAt,message})
 const mac=fingerprint(macKey),phone=fingerprint(phoneKey)
 if(mac.equals(phone))fail('invalid-config')
 return encode({...parts,macFingerprint:mac,phoneFingerprint:phone})
}

// JSON.parse keeps the last of duplicate keys. Reject such text so that no
// other parser can read a different message from the same signed bytes.
export function hasDuplicateKeys(text){
 const scopes=[]
 for(let i=0;i<text.length;i++){
  const ch=text[i]
  if(ch==='"'){
   let end=i+1
   while(text[end]!=='"'){
    if(text[end]==='\\')end++
    end++
   }
   let next=end+1
   while(next<text.length&&(text[next]===' '||text[next]==='\t'||text[next]==='\n'||text[next]==='\r'))next++
   const scope=scopes.at(-1)
   if(text[next]===':'&&scope){
    const key=JSON.parse(text.slice(i,end+1))
    if(scope.has(key))return true
    scope.add(key)
   }
   i=end
  }else if(ch==='{'||ch==='[')scopes.push(ch==='{'?new Set():null)
  else if(ch==='}'||ch===']')scopes.pop()
 }
 return false
}

// Verification alone does not establish freshness or authorize an operation.
// Each caller must match the signed session, expiry and message to its state.
export function pairedVerifier({macKey,phoneKey}={}){
 const mac=fingerprint(macKey),phone=fingerprint(phoneKey)
 if(mac.equals(phone))fail('invalid-config')
 const keys={mac:loadKey(macKey),phone:loadKey(phoneKey)}
 return envelope=>{
  const parts=envelopeParts(envelope)
  const input=encode({...parts,macFingerprint:mac,phoneFingerprint:phone})
  // node:crypto verifies ECDSA signatures in DER form unless told otherwise.
  let authentic=false
  try{authentic=verify('sha256',input,keys[parts.role],parts.signature)}catch{authentic=false}
  if(!authentic)fail('bad-signature')
  if(parts.protocol!==PROTOCOL)fail('unsupported-protocol')
  return parts
 }
}

export function signedSession({macKey,phoneKey,sessionId,expiresAt,now=Date.now}={}){
 const mac=fingerprint(macKey),phone=fingerprint(phoneKey)
 if(mac.equals(phone)||!isId(sessionId)||!Number.isSafeInteger(expiresAt)||expiresAt<0||typeof now!=='function')fail('invalid-config')
 const authenticate=pairedVerifier({macKey,phoneKey})
 const identities={mac:mac.toString('hex'),phone:phone.toString('hex')}
 let session
 try{session=signalingSession({mac:identities.mac,phone:identities.phone,sessionId,expiresAt,now})}catch{fail('invalid-config')}

 function receive(envelope){
  const parts=authenticate(envelope)
  if(parts.session!==sessionId)fail('unknown-session')
  if(parts.expiresAt!==expiresAt)fail('expiry-mismatch')
  let message
  try{
   const text=decoder.decode(parts.message)
   message=JSON.parse(text)
   if(hasDuplicateKeys(text))throw Error('duplicate-key')
  }catch{fail('invalid-message')}
  return session.receive(identities[parts.role],message)
 }
 return Object.freeze({
  protocol:PROTOCOL,
  macFingerprint:identities.mac,
  phoneFingerprint:identities.phone,
  receive,
  selected:(localType,remoteType)=>session.selected(localType,remoteType),
  pathLost:()=>session.pathLost(),
  status:()=>session.status(),
  close:()=>session.close(),
  get pairTypesAllowed(){return session.pairTypesAllowed}
 })
}
