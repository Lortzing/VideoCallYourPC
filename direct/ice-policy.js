// Direct-only ICE policy for the signaling layer (N03/N04).
// Only host, srflx and prflx candidates are accepted; any TURN relay
// candidate is rejected. Every failure is a fixed error that never contains
// the input, so it is safe to record in redacted diagnostics.
import {isIP} from 'node:net'

const MAX_CANDIDATE_BYTES=1024
const MAX_SDP_BYTES=65536
// Same total as candidateLimit in public/connection.js.
const MAX_SDP_CANDIDATES=64
const TYPES=new Set(['host','srflx','prflx'])
const TCP_TYPES=new Set(['active','passive','so'])
const ICE_CHAR=/^[A-Za-z0-9+/]+$/
const UINT=/^(0|[1-9]\d*)$/
const LABEL=/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/
const LINE_BREAK=/[\r\n\v\f\u0085\u2028\u2029]/
const NOT_PRINTABLE_ASCII=/[^\x20-\x7e]/
// Catches anything a lenient SDP parser could read as a candidate line.
const CANDIDATE_LINE=/^ *(?:a\s*=\s*)?candidate\s*:/i
const REMOTE_CANDIDATES_LINE=/^ *(?:a\s*=\s*)?remote-candidates\s*:/i

function fail(code){
 const error=new Error('ice-policy: '+code)
 error.code=code
 throw error
}

function uint(value,max){
 return UINT.test(value)&&value.length<=String(max).length&&Number(value)<=max
}

function positive(value,max){
 return value!=='0'&&uint(value,max)
}

// IPv4, IPv6 (no zone id) or a fully qualified name. Anything that only
// looks like an IP literal is rejected instead of falling through to a name.
function isAddress(value){
 if(value.length>253)return false
 if(value.includes(':'))return !value.includes('%')&&isIP(value)===6
 const labels=value.split('.')
 if(labels.every(label=>/^\d+$/.test(label)))return isIP(value)===4
 return labels.length>1&&!/^\d+$/.test(labels.at(-1))&&labels.every(label=>LABEL.test(label))
}

const FIELDS={
 raddr:isAddress,
 rport:value=>uint(value,65535),
 tcptype:value=>TCP_TYPES.has(value),
 generation:value=>uint(value,4294967295),
 ufrag:value=>ICE_CHAR.test(value)&&value.length>=4&&value.length<=256,
 'network-id':value=>UINT.test(value)&&value.length<=16,
 'network-cost':value=>UINT.test(value)&&value.length<=16
}

function checkCandidate(text){
 if(typeof text!=='string'||text.length===0)fail('invalid-input')
 if(Buffer.byteLength(text,'utf8')>MAX_CANDIDATE_BYTES)fail('too-large')
 if(LINE_BREAK.test(text))fail('line-break')
 if(NOT_PRINTABLE_ASCII.test(text))fail('invalid-character')
 const tokens=(text.startsWith('candidate:')?text.slice(10):text).split(' ')
 if(tokens.length<8||(tokens.length-6)%2!==0||tokens.includes(''))fail('invalid-structure')
 if(tokens[6]!=='typ')fail('invalid-structure')
 const type=tokens[7]
 if(/^relay$/i.test(type))fail('relay-not-allowed')
 if(!TYPES.has(type))fail('type-not-allowed')
 const [foundation,component,transport,priority,address,port]=tokens
 if(!ICE_CHAR.test(foundation)||foundation.length>32||!positive(component,256)||
    (transport!=='udp'&&transport!=='tcp')||!positive(priority,2147483647)||
    !isAddress(address)||!positive(port,65535))fail('invalid-field')
 const seen=new Set(['typ'])
 for(let i=8;i<tokens.length;i+=2){
  const key=tokens[i],value=tokens[i+1]
  if(seen.has(key))fail('duplicate-attribute')
  seen.add(key)
  if(!Object.hasOwn(FIELDS,key))fail('unknown-attribute')
  if(!FIELDS[key](value))fail('invalid-field')
 }
 // A base is required for mapped candidates and forbidden on host ones.
 const base=seen.has('raddr'),basePort=seen.has('rport')
 if(type==='host'?(base||basePort):!(base&&basePort))fail('invalid-field')
 if(seen.has('tcptype')&&transport!=='tcp')fail('invalid-field')
}

// Returns the number of candidate groups on the line.
function checkRemoteCandidates(body){
 const tokens=body.split(' ')
 if(tokens.length===0||tokens.length%3!==0||tokens.includes(''))fail('invalid-remote-candidates')
 for(let i=0;i<tokens.length;i+=3){
  if(!positive(tokens[i],256)||!isAddress(tokens[i+1])||!positive(tokens[i+2],65535))fail('invalid-remote-candidates')
 }
 return tokens.length/3
}

export function assertDirectCandidate(text){
 checkCandidate(text)
 return true
}

function countDirectSDP(sdp){
 if(typeof sdp!=='string'||sdp.length===0)fail('invalid-input')
 if(Buffer.byteLength(sdp,'utf8')>MAX_SDP_BYTES)fail('sdp-too-large')
 if(/[^\x20-\x7e\r\n]/.test(sdp))fail('invalid-character')
 let total=0
 for(const line of sdp.split(/\r\n|\n|\r/)){
  if(CANDIDATE_LINE.test(line)){
   if(!line.startsWith('a=candidate:'))fail('invalid-structure')
   if(++total>MAX_SDP_CANDIDATES)fail('too-many-candidates')
   checkCandidate(line.slice(2))
  }else if(REMOTE_CANDIDATES_LINE.test(line)){
   if(!line.startsWith('a=remote-candidates:'))fail('invalid-structure')
   total+=checkRemoteCandidates(line.slice(20))
   if(total>MAX_SDP_CANDIDATES)fail('too-many-candidates')
  }
 }
 return total
}

export function assertDirectSDP(sdp){
 countDirectSDP(sdp)
 return true
}

// One side of the candidate pair selected by the connection. A missing type
// means the pair cannot be used as evidence of a direct path.
function checkSelectedType(type){
 if(typeof type!=='string'||type.length===0)fail('missing-pair-type')
 if(/^relay$/i.test(type))fail('relay-not-allowed')
 if(!TYPES.has(type))fail('type-not-allowed')
}

// Checks the local and remote types of the selected pair, local first.
export function assertDirectPair(localType,remoteType){
 checkSelectedType(localType)
 checkSelectedType(remoteType)
 return true
}

// One authenticated peer, one negotiation. A new ICE generation needs a
// fresh instance. Never allow a second SDP to reset the trickle budget.
export function directPeerPolicy(){
 let total=null
 return {
  description(sdp){
   if(total!==null)fail('duplicate-description')
   total=countDirectSDP(sdp)
  },
  trickle(batch){
   if(total===null)fail('missing-description')
   if(!Array.isArray(batch))fail('invalid-input')
   if(total+batch.length>MAX_SDP_CANDIDATES)fail('too-many-candidates')
   for(const item of batch)checkCandidate(item)
   total+=batch.length
   return total
  }
 }
}
