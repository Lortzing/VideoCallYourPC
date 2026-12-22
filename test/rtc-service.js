// In enrollment mode only the synthetic Mac public key arrives over the pipe.
// Neither the phone key nor a preassigned route is available to the server.
import {listenLocal} from '../direct/rendezvous.js'
if(process.stdin.isTTY||process.stdout.isTTY)throw Error('pipe required')
const input=process.stdin[Symbol.asyncIterator]()
const enrollOnly=process.argv[2]==='--enroll'
const length=enrollOnly?65:130
let data=Buffer.alloc(0)
while(data.length<length){
 const part=await input.next()
 if(part.done)throw Error('missing pair')
 data=Buffer.concat([data,part.value])
}
if(data.length!==length)throw Error('invalid bootstrap')
const routeDirectory=enrollOnly&&process.argv[3]==='--registry'?process.argv[4]:undefined
const server=await listenLocal({macKey:data.subarray(0,65),enrollOnly,routeDirectory})
try{
 if(enrollOnly){
  if('bind' in server||'replace' in server)throw Error('unexpected provisioning')
  process.stdout.write(server.url+'\n')
 }else{
  const id=server.bind(data.subarray(65))
  process.stdout.write(server.url+' '+id+'\n')
 }
 await input.next()
}finally{await server.close()}
