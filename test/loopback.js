// Test only. Use a distinct HTTP loopback origin for headless Chrome. Node
// verifies both the IP and the local test certificate on the real HTTPS hop.
// A real listener also handles keepalive requests during page teardown.
import {createServer} from 'node:http'
import {request} from 'node:https'
import {readFileSync} from 'node:fs'
import {once} from 'node:events'

export async function loopbackPhone(){
 const ca=readFileSync('.local/127.0.0.1.pem')
 const target='https://127.0.0.1:18443'
 const proxy=createServer((req,res)=>{
  if(req.headers.host!==address||(req.method!=='GET'&&req.headers.origin!==origin)){
   res.writeHead(403).end()
   return
  }
  const headers={'content-type':req.headers['content-type']||'text/plain'}
  if(req.headers.cookie)headers.cookie=req.headers.cookie
  if(req.headers.origin===origin)headers.origin=target
  const client=request({hostname:'127.0.0.1',port:18443,path:req.url,method:req.method,ca,headers},response=>{
   res.writeHead(response.statusCode,response.headers)
   response.pipe(res)
  })
  client.on('error',()=>res.writeHead(502).end())
  req.pipe(client)
 })
 proxy.listen(0,'127.0.0.1')
 await once(proxy,'listening')
 const address='127.0.0.1:'+proxy.address().port
 const origin='http://'+address
 return {
  url(link){
   if(new URL(link).origin!==target)throw Error('Loopback invitation expected')
   return link.replace(target,origin)
  },
  close(){proxy.close();proxy.closeAllConnections()}
 }
}
