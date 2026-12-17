// Private pipe partner to LivePairCheck. Never emit these bytes to a terminal.
import assert from 'node:assert/strict'
import {writeSync} from 'node:fs'
import {listenLocal} from '../direct/rendezvous.js'
import {client} from './rendezvous-client.js'

if(process.stdin.isTTY||process.stdout.isTTY)throw Error('pipe required')
const input=process.stdin[Symbol.asyncIterator]()
let pending=Buffer.alloc(0)
async function read(n){
 while(pending.length<n){
  const {value,done}=await input.next()
  if(done)throw Error('truncated input')
  pending=Buffer.concat([pending,value])
 }
 const bytes=pending.subarray(0,n)
 pending=pending.subarray(n)
 return bytes
}
const server=await listenLocal({macKey:await read(65),now:()=>1000})
try{
 const p=client(server.url,server.bind(await read(65)))
 for(const action of ['register','lookup','dial','offline']){
  const {role,session,expiresAt}=await p.challenge(action)
  writeSync(1,Buffer.from(session))
  const signature=await read((await read(1))[0])
  const message=await read((await read(1))[0])
  const result=await p.deliver('presence',{role,session,expiresAt},message,signature)
  if(action==='dial')assert.ok(result.session.length===64&&result.expiresAt===31000)
  else assert.equal(result.online,action!=='offline')
 }
}finally{await server.close()}
