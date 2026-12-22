import test from 'node:test'
import assert from 'node:assert/strict'
import {request} from 'node:https'
import {execFileSync,spawnSync} from 'node:child_process'
import {generateKeyPairSync,sign} from 'node:crypto'
import {readFileSync,mkdtempSync,rmSync,writeFileSync,existsSync,chmodSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {serveHTTPS} from '../direct/https-service.js'
import {enrollMessage} from '../direct/enrollment.js'
import {PROTOCOL,signingInput} from '../direct/signed-session.js'
import {offer,answer} from './rendezvous-descriptions.js'

function identity(){
 const {privateKey,publicKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'})
 return {privateKey,raw:publicKey.export({format:'der',type:'spki'}).subarray(-65)}
}

test('TLS certificate, authority, dual enrollment, authenticated dial and fresh lease',async t=>{
 const dir=mkdtempSync(join(tmpdir(),'vc-https-'))
 let server
 t.after(async()=>{await server?.close();rmSync(dir,{recursive:true,force:true})})
 const keyPath=join(dir,'test.key'),certPath=join(dir,'test.pem')
 execFileSync('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-days','1',
  '-subj','/CN=signal.example.test','-addext','subjectAltName=DNS:signal.example.test',
  '-keyout',keyPath,'-out',certPath],{stdio:'ignore'})
 const mac=identity(),phone=identity(),cert=readFileSync(certPath)
 const options={endpoint:'https://signal.example.test/v1',bindAddress:'127.0.0.1',port:0,
   routeDirectory:dir,macKey:mac.raw,cert,key:readFileSync(keyPath)}
 const ownerPath=join(dir,'signal-owner.pub')
 writeFileSync(ownerPath,mac.raw)
 function preflight(extra={}){
  const result=spawnSync(process.execPath,['direct/https-service.js','--check'],{ timeout:5000,
   env:{VC_SIGNAL_ENDPOINT:options.endpoint,VC_SIGNAL_DIRECTORY:dir,VC_MAC_PUBLIC_KEY_FILE:ownerPath,
    VC_TLS_CERT_FILE:certPath,VC_TLS_KEY_FILE:keyPath,...extra}})
  assert.equal(existsSync(join(dir,'registrations.sqlite')),false)
  return result.status
 }
 chmodSync(keyPath,0o600)
 assert.equal(preflight(),0)
 assert.equal(preflight({VC_SIGNAL_ENDPOINT:'https://SIGNAL.example.test:443/v1'}),0)
 assert.equal(preflight({VC_SIGNAL_PORT:'0'}),1)
 assert.equal(preflight({VC_MAC_PUBLIC_KEY_FILE:certPath}),1)
 chmodSync(keyPath,0o644)
 assert.equal(preflight(),1)
 chmodSync(keyPath,0o600)
 await assert.rejects(serveHTTPS({...options,endpoint:'https://wrong.example.test/v1'}))
 await assert.rejects(serveHTTPS({...options,endpoint:'http://signal.example.test/v1'}))
 server=await serveHTTPS(options)
 function post(data,overrides={}){
  return new Promise((resolve,reject)=>{
   const body=Buffer.from(JSON.stringify(data))
   const req=request({hostname:'127.0.0.1',port:server.port,method:'POST',path:'/v1',agent:false,
    ca:cert,servername:'signal.example.test',rejectUnauthorized:true,
    headers:{Host:'signal.example.test','Content-Type':'application/json','Content-Length':body.length},
    ...overrides},res=>{
     const chunks=[]
     res.on('data',chunk=>chunks.push(chunk))
     res.on('end',()=>resolve({status:res.statusCode,...JSON.parse(Buffer.concat(chunks))}))
    })
   req.on('error',reject)
   req.end(body)
  })
 }
 const challenge={op:'enroll-challenge',phoneKey:phone.raw.toString('base64')}
 await assert.rejects(post(challenge,{ca:[]}),{code:'DEPTH_ZERO_SELF_SIGNED_CERT'})
 await assert.rejects(post(challenge,{servername:'wrong.example.test'}),{code:'ERR_TLS_CERT_ALTNAME_INVALID'})
 assert.equal((await post(challenge,{path:'/other'})).status,400)
 assert.equal((await post(challenge,{headers:{Host:'other.example.test','Content-Type':'application/json'}})).status,400)
 const ticket=await post(challenge)
 assert.equal(ticket.status,200)
 function pack({session,expiresAt},role,message){
  const data={protocol:PROTOCOL,role,session,expiresAt,message}
  const input=signingInput({...data,macKey:mac.raw,phoneKey:phone.raw})
  const signature=sign('sha256',input,role==='mac'?mac.privateKey:phone.privateKey)
  return {...data,message:message.toString('base64'),signature:signature.toString('base64')}
 }
 for(const role of ['mac','phone']){
  const result=await post({op:'enroll-agree',packet:pack(ticket,role,enrollMessage('agree'))})
  assert.ok(result.agreed&&result.complete===(role==='phone'))
 }
 const {route:id}=await post({op:'enroll-poll',packet:pack(ticket,'phone',enrollMessage('poll'))})
 assert.ok(typeof id==='string'&&id.length===64)
 async function presence(operation){
  const proof=await post({action:'challenge',operation,id})
  assert.equal(proof.status,200)
  return post({action:'presence',id,packet:pack(proof,proof.role,Buffer.from('vcdirect-presence/1/'+operation))})
 }
 assert.ok((await presence('register')).online)
 const dial=await presence('dial')
 assert.ok(dial.session)
 for(const [role,sdp,operation] of [['mac',offer,'lookup'],['phone',answer,'register']]){
  const message=Buffer.from(JSON.stringify({sdp,seq:1,session:dial.session,type:'description'}))
  const signal={action:'signal',id,packet:pack(dial,role,message)}
  assert.ok((await post(signal)).accepted)
  const peer=await presence(operation)
  assert.ok(peer.call?.packet?.message===signal.packet.message)
  assert.equal((await post(signal)).status,400)
 }
 const end=Buffer.from(JSON.stringify({seq:2,session:dial.session,type:'hangup'}))
 assert.ok((await post({action:'signal',id,packet:pack(dial,'phone',end)})).accepted)
 assert.ok(!(await presence('lookup')).call)
 assert.ok((await presence('dial')).session)
 await server.close()
 server=await serveHTTPS(options)
 const fresh=await presence('lookup')
 assert.ok(fresh.status===200&&!fresh.online&&!fresh.call)
 assert.ok((await presence('register')).online)
 assert.ok((await presence('dial')).session)
 const retire={op:'retire-route',packet:pack({session:id,expiresAt:Date.now()+45000},
   'mac',Buffer.from('vcdirect-retire/1'))}
 assert.ok((await post(retire)).retired)
 assert.equal((await post(retire)).status,400)
 await server.close()
 server=await serveHTTPS(options)
 assert.equal(server.revokePhone(phone.raw),false)
 assert.equal((await post({action:'challenge',operation:'lookup',id})).status,400)
})
