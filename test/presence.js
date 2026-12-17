import test from 'node:test'
import assert from 'node:assert/strict'
import {generateKeyPairSync,sign} from 'node:crypto'
import {presence,macDirectory} from '../direct/presence.js'
import {PROTOCOL,signingInput} from '../direct/signed-session.js'

function key(){
 const {publicKey,privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'})
 return {raw:publicKey.export({format:'der',type:'spki'}).subarray(-65),privateKey}
}
const mac=key(),phone=key(),other=key()
function setup(){
 let time=1000
 const keys={macKey:mac.raw,phoneKey:phone.raw}
 const p=presence({...keys,now:()=>time})
 function envelope({role,session,expiresAt,action},body='vcdirect-presence/1/'+action,
                   signer=role==='mac'?mac:phone){
  const data={protocol:PROTOCOL,role,session,expiresAt,message:Buffer.from(body)}
  return {...data,signature:sign('sha256',signingInput({...keys,...data}),signer.privateKey)}
 }
 return {...p,envelope,at:value=>time=value,send:action=>p.receive(envelope(p.challenge(action)))}
}

test('90s lease renewal, offline and expiry boundary',()=>{
 const p=setup()
 assert.equal(p.send('lookup').online,false)
 assert.throws(()=>p.send('dial'),{code:'offline'})
 assert.equal(p.send('register').expiresAt,91000)
 p.at(31000)
 assert.equal(p.send('register').expiresAt,121000)
 p.at(120999)
 assert.equal(p.send('lookup').online,true)
 p.at(121000)
 assert.equal(p.send('lookup').online,false)
 p.send('register')
 const stale=p.envelope(p.challenge('register'))
 p.send('offline')
 assert.throws(()=>p.receive(stale),{code:'unknown-challenge'})
 assert.equal(p.send('lookup').online,false)
})
test('wrong signer, action, role or deadline cannot burn a legitimate challenge',()=>{
 const p=setup(),t=p.challenge('register')
 assert.throws(()=>p.receive(p.envelope(t,undefined,other)),{code:'bad-signature'})
 for(const bad of [{role:'phone'},{expiresAt:t.expiresAt+1},{action:'dial'},{action:'register\0'}])
  assert.throws(()=>p.receive(p.envelope({...t,...bad})),{code:'challenge-mismatch'})
 assert.equal(p.receive(p.envelope(t)).online,true)
 assert.throws(()=>p.receive(p.envelope(t)),{code:'unknown-challenge'})
})
test('deadline, capacity, rollback and shutdown',()=>{
 const p=setup()
 assert.throws(()=>p.challenge('media'),{code:'unknown-action'})
 const first=p.envelope(p.challenge('lookup'))
 for(let i=1;i<32;i++)p.challenge('lookup')
 assert.throws(()=>p.challenge('lookup'),{code:'too-many-challenges'})
 p.at(16000)
 assert.throws(()=>p.receive(first),{code:'expired'})
 p.send('register')
 p.at(15999)
 assert.throws(()=>p.send('lookup'),{code:'clock-invalid'})
 assert.throws(()=>p.send('lookup'),{code:'closed'})
})
test('signed hangup frees slot, old packets cannot affect a fresh call',()=>{
 const p=setup()
 p.send('register')
 const a=p.send('dial')
 const hangup=call=>p.envelope({...call,role:'phone'},JSON.stringify({session:call.session,seq:1,type:'hangup'}))
 assert.throws(()=>p.send('dial'),{code:'busy'})
 assert.equal(p.negotiate(hangup(a)),true)
 const b=p.send('dial')
 assert.notEqual(a.session,b.session)
 assert.throws(()=>p.negotiate(hangup(a)),{code:'unknown-session'})
 p.at(b.expiresAt)
 assert.throws(()=>p.negotiate(hangup(b)),{code:'no-call'})
 p.send('dial')
 p.send('offline')
 assert.throws(()=>p.negotiate(hangup(b)),{code:'no-call'})
})
test('pairing generation invalidation and key replacement',()=>{
 const p=setup(),q=setup()
 const packet=p.envelope(p.challenge('register'))
 p.close()
 assert.throws(()=>p.receive(packet),{code:'closed'})
 assert.throws(()=>q.receive(packet),{code:'unknown-challenge'})
 const replaced=presence({macKey:other.raw,phoneKey:phone.raw,now:()=>1000})
 assert.throws(()=>replaced.receive(packet),{code:'bad-signature'})
})

test('one Mac has one negotiation slot across phones and drops old generations',()=>{
 let time=1000
 const directory=macDirectory({macKey:mac.raw,now:()=>time})
 function bind(device){
  const link=directory.bind(device.raw)
  return action=>{
   const {role,session,expiresAt}=link.challenge(action)
   const data={role,session,expiresAt,protocol:PROTOCOL,message:Buffer.from('vcdirect-presence/1/'+action)}
   const input=signingInput({...data,macKey:mac.raw,phoneKey:device.raw})
   return link.receive({...data,signature:sign('sha256',input,(role==='mac'?mac:device).privateKey)})
  }
 }
 const a=bind(phone),b=bind(other)
 a('register')
 b('register')
 time=a('dial').expiresAt-1
 assert.throws(()=>b('dial'),{code:'busy'})
 time++
 b('dial')
 assert.throws(()=>a('dial'),{code:'busy'})
 assert.equal(directory.revoke(other.raw),true)
 assert.throws(()=>b('lookup'),{code:'closed'})
 a('dial')
 const next=bind(phone)
 assert.throws(()=>a('dial'),{code:'closed'})
 assert.equal(next('lookup').online,false)
 directory.revokeAll()
 assert.throws(()=>next('lookup'),{code:'closed'})
})
test('dial expires with the original lease even after early renewal',()=>{
 const p=setup()
 const lease=p.send('register')
 p.at(lease.expiresAt-10000)
 const call=p.send('dial')
 assert.equal(call.expiresAt,lease.expiresAt)
 p.at(lease.expiresAt-1)
 p.send('register')
 assert.ok(p.active())
 p.at(lease.expiresAt)
 assert.ok(!p.active())
 assert.equal(p.send('dial').expiresAt,lease.expiresAt+30000)
})
