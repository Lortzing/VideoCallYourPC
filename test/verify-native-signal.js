// Invoked by test/key-interop.sh, no fixture files or raw values in logs.
import {readFileSync} from 'node:fs'
import assert from 'node:assert/strict'
import {signedSession,PROTOCOL} from '../direct/signed-session.js'

const input=JSON.parse(readFileSync(0,'utf8'))
const bytes=key=>Buffer.from(input[key],'base64')
const {session,expiresAt}=input
const link=signedSession({macKey:bytes('mac'),phoneKey:bytes('phone'),
 sessionId:session,expiresAt,now:()=>expiresAt-1000})
for(const role of ['mac','phone']){
 const message=bytes('message')
 const envelope={protocol:PROTOCOL,role,session,expiresAt,signature:bytes(role+'Signature'),message}
 assert.throws(()=>link.receive({...envelope,message:Buffer.concat([message,Buffer.from(' ')])}),{code:'bad-signature'})
 assert.equal(link.receive(envelope),true)
 assert.throws(()=>link.receive(envelope),{code:'stale-sequence'})
}
assert.equal(link.pairTypesAllowed,false)
link.close()
console.log('Swift and JVM signaling signatures accepted by Node, tampering and replay rejected')
