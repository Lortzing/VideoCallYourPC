// Fresh throwaway keys only. Stream to a native test process, never to a terminal.
import {generateKeyPairSync} from 'node:crypto'
import assert from 'node:assert/strict'
import {pairingHandshake,pairingSigningInput,pairingTranscript} from '../direct/pairing.js'

function ephemeral(){
 const {publicKey,privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'})
 const {x,y}=publicKey.export({format:'jwk'})
 return {privateKey,publicKey:Buffer.concat([Buffer.of(4),Buffer.from(x,'base64url'),Buffer.from(y,'base64url')])}
}
function field(bytes){
 const data=Buffer.from(bytes)
 const size=Buffer.alloc(4)
 size.writeUInt32BE(data.length)
 return Buffer.concat([size,data])
}
function vector(pairingId){
 const mac=pairingHandshake({role:'mac',pairingId,key:ephemeral()})
 const invite=mac.invite()
 const phone=pairingHandshake({role:'phone',invite,key:ephemeral()})
 const offer=phone.offer(),answer=mac.receive(offer),reveal=phone.receive(answer)
 mac.receive(reveal)
 const code=mac.checkCode()
 assert.ok(code===phone.checkCode())
 const acceptedMac=mac.confirm(code),acceptedPhone=phone.confirm(code)
 mac.receive(acceptedPhone)
 phone.receive(acceptedMac)
 assert.ok(mac.take().peerFingerprint===phone.take().phoneFingerprint)
 let head=Buffer.alloc(32)
 const parts=[]
 for(const msg of [invite,offer,answer,reveal,acceptedMac,acceptedPhone]){
  assert.ok(head.equals(msg.previous))
  const input=pairingSigningInput(msg)
  if(msg.step!=='accept')head=pairingTranscript(head,input)
  parts.push(field(Buffer.concat([input,field(msg.signature)])))
 }
 return Buffer.concat([...parts,field(head),field(code)])
}
if(process.stdout.isTTY)throw Error('pipe required')
for(const id of ['synthetic-a','跨端-2','a'.repeat(128)])process.stdout.write(vector(id))
