// Provision one synthetic pair over inherited pipes. No request logging.
import {listenLocal} from '../direct/rendezvous.js'
if(process.stdin.isTTY||process.stdout.isTTY)throw Error('pipe required')
const input=process.stdin[Symbol.asyncIterator]()
let data=Buffer.alloc(0)
while(data.length<130){
 const part=await input.next()
 if(part.done)throw Error('missing pair')
 data=Buffer.concat([data,part.value])
}
const server=await listenLocal({macKey:data.subarray(0,65)})
try{
 const id=server.bind(data.subarray(65))
 process.stdout.write(server.url+' '+id+'\n')
 await input.next()
}finally{await server.close()}
