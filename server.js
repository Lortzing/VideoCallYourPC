import http from 'node:http'
import https from 'node:https'
import {randomBytes,randomInt,X509Certificate} from 'node:crypto'
import {execFileSync as run} from 'node:child_process'
import {readFileSync as read,existsSync,mkdirSync,statSync} from 'node:fs'
import {networkInterfaces} from 'node:os'
import {isIPv4} from 'node:net'
import {fileURLToPath} from 'node:url'
import {microphone} from './microphone.js'
process.chdir(fileURLToPath(new URL('.',import.meta.url)))
process.umask(0o077)
mkdirSync('.local',{recursive:true})
const ip=process.env.LAN_IP || Object.entries(networkInterfaces()).filter(([k])=>k.startsWith('en')).flatMap(([,v])=>v).find(x=>x.family==='IPv4'&&!x.internal)?.address
if(!isIPv4(ip)) throw Error('请先连接 Wi-Fi 或设置 LAN_IP')
const local='http://127.0.0.1:18787', remote='https://'+ip+':18443'
const cert='.local/'+ip+'.pem', key=cert+'.key'
if(!existsSync(cert)||!existsSync(key)||Date.parse(new X509Certificate(read(cert)).validTo)<Date.now()+86400000){
 run('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-days','14','-subj','/CN=VideoCallYourPC','-addext','subjectAltName=IP:'+ip,'-keyout',key,'-out',cert],{stdio:'ignore'})
}
if(!existsSync('.local/qr')||statSync('qr.swift').mtimeMs>statSync('.local/qr').mtimeMs)run('swiftc',['qr.swift','-o','.local/qr'])
const token=()=>randomBytes(24).toString('base64url')
const admin=token()
if(!existsSync('.local/microphone')||statSync('microphone.swift').mtimeMs>statSync('.local/microphone').mtimeMs)run('swiftc',['microphone.swift','-o','.local/microphone'])
const mic=microphone()
const voice=mode=>run('/usr/bin/osascript',['skydive.applescript',mode],{timeout:8500,encoding:'utf8'}).trim()
let owned=false,warning=''
function release(){
 if(owned){
  try{
   if(voice('stop')!=='off')throw Error()
   owned=false;warning=''
  }catch{
   warning='未确认 Skydive 已停止，请手动停止语音并检查系统输入'
   console.warn(warning)
   return
  }
 }
 mic.restore()
}
process.on('exit',release)
for(const signal of ['SIGTERM','SIGINT','SIGHUP'])process.on(signal,()=>process.exit(0))
let invite,expires,call,qr,armed
function reset(){
 release()
 armed=false
 call=null;invite=token();expires=Date.now()+300000;qr=null
}
reset()
setInterval(()=>{
 if(!call){if(Date.now()>expires) reset();return}
 if(Date.now()-Math.min(call.host,call.phone)>20000||(!call.answer&&Date.now()-call.created>90000))reset()
},1000)
function handler(host){
 const origin=host?local:remote
 return async(req,res)=>{
  res.setHeader('Cache-Control','no-store')
  res.setHeader('Referrer-Policy','no-referrer')
  res.setHeader('Content-Security-Policy',"default-src 'self'; img-src data:; frame-ancestors 'none'; base-uri 'none'")
  const fail=(code=403)=>{res.writeHead(code);res.end()}
  const json=data=>{res.setHeader('Content-Type','application/json');res.end(JSON.stringify(data))}
  try{
   if(req.headers.host!==new URL(origin).host)return fail()
   const files={'/':['index.html','text/html; charset=utf-8'],'/app.js':['app.js','text/javascript'],'/app.css':['app.css','text/css']}
   if(req.method==='GET'&&Object.hasOwn(files,req.url)){
    const [name,type]=files[req.url];res.setHeader('Content-Type',type);return res.end(read('public/'+name))
   }
   if(req.method!=='POST'||req.headers.origin!==origin||req.headers['content-type']!=='application/json')return fail()
   let body=''
   for await(const chunk of req){body+=chunk;if(body.length>65536)return fail(413)}
   const {auth,id,sdp,known,routed,autoInput}=JSON.parse(body)
   if(host&&auth!==admin)return fail()
   if(host&&req.url==='/shutdown'&&!call&&!armed){
    res.once('finish',()=>process.exit(0))
    return json({})
   }
   if(host&&req.url==='/microphone'){
    const m=mic.status();return json({...m,warning:warning||m.warning})
   }
   if(host&&req.url==='/arm'&&!call){
    reset()
    if(owned||!mic.status().available)return fail()
    armed=true
    return json({invite})
   }
   const valid=typeof sdp==='string'&&sdp.startsWith('v=0')
   if(!host&&req.url==='/dial'){
    if(auth!==invite||call||Date.now()>expires||!valid)return fail()
    const now=Date.now()
    call={id:token(),auto:armed?invite:null,pin:String(randomInt(100000,1000000)),offer:sdp,created:now,host:now,phone:now}
    invite=null;qr=null
    return json({id:call.id,pin:call.pin})
   }
   if(host&&req.url==='/status'){
    if(!call){
     if(known===invite)return json({idle:true})
     const link=remote+'/#'+invite
     qr??='data:image/png;base64,'+run('.local/qr',[link]).toString('base64')
     return json({idle:true,invite,link,qr,expires,fingerprint:new X509Certificate(read(cert)).fingerprint256})
    }
    call.host=Date.now()
    return json({id:call.id,auto:call.auto,pin:call.pin,offer:id===call.id?undefined:call.offer})
   }
   if(host&&req.url==='/refresh'&&!call){reset();return json({})}
   if(!call||id!==call.id||(!host&&auth!==call.id))return fail()
   if(req.url==='/end'){reset();return json({})}
   if(host&&req.url==='/answer'&&valid&&!call.answer){
    if(call.auto&&(!autoInput||!routed))return json({error:'自动接听需要 BlackHole 2ch'})
    if(autoInput===true&&routed===true){
     try{mic.activate()}catch(e){return json({error:e.message})}
    }
    if(call.auto){
     try{
      owned=true
      const result=voice('start')
      if(result==='busy'){owned=false;return json({error:'请先关闭现有 Skydive 语音'})}
      if(result!=='on')throw Error()
     }catch{return json({error:'无法确认 Skydive 监听，请检查辅助功能与自动化权限'})}
    }
    call.answer=sdp;call.routed=routed===true;return json({})
   }
   if(!host&&req.url==='/status'){call.phone=Date.now();return json({routed:call.routed,answer:known?undefined:call.answer})}
   fail()
  }catch{fail(400)}
 }
}
https.createServer({key:read(key),cert:read(cert)},handler(false)).listen(18443,ip)
http.createServer(handler(true)).listen(18787,'127.0.0.1',()=>{
 const url=local+'/#'+admin
 console.log('Mac 控制台（仅本机） '+url)
 console.log('手机端 '+remote+'  证书 SHA256 '+new X509Certificate(read(cert)).fingerprint256)
 if(!process.env.NO_OPEN)run('open',['-a','Google Chrome',url])
})
