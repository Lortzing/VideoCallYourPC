// One provisioned Mac per service. No HTTP listener, owner API or test bootstrap.
import {createServer} from 'node:https'
import {isIP} from 'node:net'
import {X509Certificate} from 'node:crypto'
import {lstatSync,readFileSync} from 'node:fs'
import {pathToFileURL} from 'node:url'
import {startSignaling} from './signaling-service.js'
import {validateDeviceKey} from './signed-session.js'

function check(value){if(!value)throw Error('invalid-service-configuration')}

function read(path,privateFile=false){
 const file=lstatSync(path)
 check(file.isFile()&&file.size>0&&file.size<=1024*1024)
 if(privateFile)check((file.mode&0o077)===0&&file.nlink===1)
 return readFileSync(path)
}

function limiter(){
 let start=performance.now(),total=0
 const buckets=new Map()
 return req=>{
  const now=performance.now()
  if(now-start>=10000){start=now;total=0;buckets.clear()}
  const address=req.socket.remoteAddress
  if(!req.socket.encrypted||!address||++total>1200)return false
  const count=(buckets.get(address)??0)+1
  buckets.set(address,count)
  return count<=240
 }
}

function prepareHTTPS({endpoint,bindAddress,port,routeDirectory,macKey,cert,key}){
 check(isIP(bindAddress)&&Number.isInteger(port)&&port>=0&&port<=65535)
 check(typeof routeDirectory==='string'&&routeDirectory.length>0)
 const dir=lstatSync(routeDirectory)
 check(dir.isDirectory()&&dir.uid===process.getuid()&&(dir.mode&0o077)===0)
 validateDeviceKey(macKey)
 const url=new URL(endpoint)
 check(url.protocol==='https:'&&url.pathname==='/v1'&&!url.username&&!url.password&&
       /^https:\/\/[a-z0-9.-]+(?::[0-9]{1,5})?\/v1$/i.test(endpoint)&&
       url.port!=='0'&&url.hostname.includes('.')&&!isIP(url.hostname)&&
       /^[a-z0-9.-]+$/.test(url.hostname))
 const leaf=new X509Certificate(cert)
 check(leaf.checkHost(url.hostname,{subject:'never'})&&Date.parse(leaf.validFrom)<=Date.now()&&
       Date.now()<Date.parse(leaf.validTo))
 // Construct TLS before touching the registry, including cert/key matching.
 const server=createServer({key,cert,minVersion:'TLSv1.2',handshakeTimeout:5000,
  maxHeaderSize:4096,requestTimeout:5000,headersTimeout:5000,connectionsCheckingInterval:1000})
 return {server,url}
}

export async function serveHTTPS(options){
 const {server,url}=prepareHTTPS(options)
 const {macKey,routeDirectory,bindAddress,port}=options
 const api=await startSignaling({macKey,enrollOnly:true,routeDirectory,bindAddress,port,
  createServer:(_,handler)=>server.on('request',handler),authority:()=>url.host,allow:limiter()})
 return {port:api.port,close:api.close,revokePhone:api.revokePhone}
}

if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 const env=process.env
 try{
  const port=Number(env.VC_SIGNAL_PORT||8443)
  check(port>0)
  check(process.argv.length===2||(process.argv.length===3&&process.argv[2]==='--check'))
  const options={endpoint:env.VC_SIGNAL_ENDPOINT,bindAddress:env.VC_SIGNAL_BIND||'127.0.0.1',
   port,routeDirectory:env.VC_SIGNAL_DIRECTORY,macKey:read(env.VC_MAC_PUBLIC_KEY_FILE),
   cert:read(env.VC_TLS_CERT_FILE),key:read(env.VC_TLS_KEY_FILE,true)}
  if(process.argv[2]==='--check'){
   prepareHTTPS(options)
   console.log('HTTPS configuration checked without opening registry or listener')
  }else{
   const service=await serveHTTPS(options)
   console.log('HTTPS signaling ready')
   let stopping=false
   const stop=async()=>{
    if(stopping)return
    stopping=true
    try{await service.close()}catch{process.exitCode=1}
   }
   process.on('SIGINT',stop)
   process.on('SIGTERM',stop)
  }
 }catch{
  console.error('HTTPS signaling unavailable. Check service configuration, registry and listener.')
  process.exitCode=1
 }
}
