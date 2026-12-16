import {createInterface} from 'node:readline'
import http from 'node:http'
import https from 'node:https'
import {startFloating} from './floating.js'
import {displaySource,requestDisplay} from './display.js'
import {createDesk,token,cookie,message} from './desk.js'
import {phoneConfig,notificationRelay} from './network.js'
import {dispatchSkydive,inspectSkydive} from './tasks.js'
import {taskPlan,schedules} from './cron.js'
import {randomInt,X509Certificate} from 'node:crypto'
import {execFileSync as run} from 'node:child_process'
import {readFileSync as read,existsSync,mkdirSync,statSync} from 'node:fs'
import {networkInterfaces} from 'node:os'
import {isIPv4} from 'node:net'
import {fileURLToPath} from 'node:url'
import {microphone} from './microphone.js'
import {startReport,exchange,event,observe,finish,expiry,previewStatus} from './signaling.js'
process.chdir(fileURLToPath(new URL('.',import.meta.url)))
process.umask(0o077)
mkdirSync('.local',{recursive:true})
const ip=process.env.LAN_IP || Object.entries(networkInterfaces()).filter(([k])=>k.startsWith('en')).flatMap(([,v])=>v).find(x=>x.family==='IPv4'&&!x.internal)?.address
if(!isIPv4(ip)) throw Error('请先连接 Wi-Fi 或设置 LAN_IP')
const local='http://127.0.0.1:18787'
const {origin:remote,tls}=phoneConfig(ip,process.env)
const cert='.local/'+ip+'.pem', key=cert+'.key'
if(!tls&&(!existsSync(cert)||!existsSync(key)||Date.parse(new X509Certificate(read(cert)).validTo)<Date.now()+86400000)){
 run('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-days','14','-subj','/CN=VideoCallYourPC','-addext','subjectAltName=IP:'+ip,'-keyout',key,'-out',cert],{stdio:'ignore'})
}
if(!existsSync('.local/qr')||statSync('qr.swift').mtimeMs>statSync('.local/qr').mtimeMs)run('swiftc',['qr.swift','-o','.local/qr'])
const credentials=tls||{key:read(key),cert:read(cert)}
const admin=token()
if(!existsSync('.local/microphone')||statSync('microphone.swift').mtimeMs>statSync('.local/microphone').mtimeMs)run('swiftc',['microphone.swift','-o','.local/microphone'])
const mic=microphone()
const voice=mode=>run('/usr/bin/osascript',['skydive.applescript',mode],{timeout:8500,encoding:'utf8',stdio:'pipe'}).trim()
let owned=false,warning=''
function startVoice(){
 try{
  const result=voice('start')
  owned=result!=='busy'
  return result
 }catch(error){
  // The script writes this marker only after ruling out an existing session.
  // An exception after clicking Start may still leave the microphone live.
  owned=String(error.stderr).includes('VCPC_START_ATTEMPT')
  if(!owned)warning='未确认 Skydive 启动状态，请手动检查语音'
  throw error
 }
}
function release(){
 call?.display?.stop()
 releaseVoice()
}
function releaseVoice(){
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
let invite,expires,call,qr,armed,previous,designated,lastConsole=0
const testing=process.env.VC_TEST==='1'
if(testing&&ip!=='127.0.0.1')throw Error('测试仅允许回环')
const toolToken=testing&&process.env.VC_TEST_PANEL||token()
let floating
const relay=!testing&&notificationRelay(process.env.VC_NOTIFY_URL)
const desk=createDesk(testing?'.local/test-'+process.pid+'.json':'.local/desk.json',{
 push:relay||undefined,
 dispatch:!testing&&process.env.VC_SKYDIVE_TASKS==='1'?dispatchSkydive:undefined,
 isBusy:()=>!!(call||armed||owned)
})
let indicated
function showTaskIndicator(){
 // The native button exists even when its web panel hasn't been opened.
 const unread=desk.tasks.list().some(t=>t.unread)
 if(floating?.stdin.writable&&unread!==indicated){
  floating.stdin.write(unread?'unread\n':'clear\n')
  indicated=unread
 }
}
setInterval(()=>desk.tasks.tick().then(showTaskIndicator).catch(()=>console.warn('任务状态写入失败')),3000)
function launchAssistant(current){
 // Called once, only after the authenticated phone confirms a rendered frame.
 if(current.sky||!current.direct||!current.answer||current.report.phone.video!=='frame'||current.report.host.connection!=='connected')return
 const talk=current.direct.mode==='voice'
 try{
  if(owned)throw Error()
  if(!testing)run('open',['-a','/Applications/ChatGPT.app/Contents/Resources/Skydive.app'],{timeout:3000})
  if(!talk)current.sky='opened'
  else if(testing)current.sky='on'
  else{
   const result=startVoice()
   if(result==='busy')current.sky='busy'
   else{
    if(result!=='on')throw Error()
    current.sky='on'
   }
  }
 }catch{
  current.sky='failed'
  if(owned)releaseVoice()
 }
 event(current.report,'server','skydive-'+current.sky)
}
function reset(side,reason){
 if(call){
  finish(call.report,side,reason)
  previous={id:call.id,report:call.report}
 }
 release()
 designated=undefined
 armed=false
 call=null;invite=token();expires=Date.now()+300000;qr=null
}
reset()
setInterval(()=>{
 if(!call){if(Date.now()>expires||designated&&!desk.device(designated))reset();return}
 if(call.device&&!desk.device(call.device))return reset('server','revoked')
 const reason=expiry(call,Date.now())
 if(reason)reset('server',reason)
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
   const files={'/':['index.html','text/html; charset=utf-8'],'/app.js':['app.js','text/javascript'],'/desk.js':['desk.js','text/javascript'],'/display.js':['display.js','text/javascript'],'/connection.js':['connection.js','text/javascript'],'/preview.js':['preview.js','text/javascript'],'/app.css':['app.css','text/css']}
   for(const asset of ['tools.js','board.js','ink.js','tools.css'])files['/'+asset]=[asset,asset.endsWith('.css')?'text/css':'text/javascript']
   if(host)files['/panel.js']=['panel.js','text/javascript']
   if(host&&req.method==='GET'&&req.url==='/tools'){
    res.setHeader('Content-Type','text/html; charset=utf-8')
    return res.end(read('public/index.html','utf8').replace('<body>','<body class="native">').replace('/app.js','/panel.js'))
   }
   if(req.method==='GET'&&Object.hasOwn(files,req.url)){
    const [name,type]=files[req.url];res.setHeader('Content-Type',type);return res.end(read('public/'+name))
   }
   if(req.method!=='POST'||req.headers.origin!==origin)return fail()
   if(host&&req.url==='/frame'){
    const preview=call?.preview
    if(!preview||req.headers.authorization!=='Bearer '+admin||req.headers['x-call-id']!==call.id||
       req.headers['content-type']!=='image/jpeg')return fail()
    const chunks=[]
    let size=0
    for await(const chunk of req){
     size+=chunk.length
     if(size>512*1024)return fail(413)
     chunks.push(chunk)
    }
    if(call?.preview!==preview||size<4)return fail()
    const image=Buffer.concat(chunks)
    if(image.readUInt16BE(0)!==0xffd8||image.readUInt16BE(size-2)!==0xffd9)return fail(400)
    preview.image=image
    preview.seq++
    return json({seq:preview.seq})
   }
   if(req.headers['content-type']!=='application/json')return fail()
   const chunks=[]
   let length=0
   for await(const chunk of req){
    length+=chunk.length
    if(length>65536)return fail(413)
    chunks.push(chunk)
   }
   const data=JSON.parse(Buffer.concat(chunks).toString('utf8'))
   const {auth,id,sdp,known,routed,autoInput,ice,metrics,reason,allowPreview,preview,after}=data
   const device=!host&&desk.identify(req.headers.cookie)
   const side=host?'host':'phone'
   const panel=host&&auth===toolToken
   if(panel){
    if(req.url==='/tools/status')return json({
     id:call?.toolId,confirmed:call?.confirmed,ready:!!(call?.answer&&(call.preview||call.report.host.connection==='connected'||call.report.phone.video==='frame'))
    })
    if(req.url==='/desk'){
     if(![undefined,'preview-plan','preview-cron','create','delete','pause','resume','result','run','read','cancel'].includes(data.action))return fail()
    }else if(!['/reply','/end'].includes(req.url)||!call||call.toolId!==id)return fail()
   }else if(host&&auth!==admin)return fail()
   if(!host&&req.url==='/me'){
    if(!device)return json({trusted:false})
    return json({trusted:true,mode:device.direct?.mode,name:device.name,expires:device.expires,inbox:device.inbox})
   }
   if(!host&&req.url==='/forget'&&device){
    desk.revoke(device.id)
    if(call?.device===device.id||designated===device.id)reset('server','revoked')
    res.setHeader('Set-Cookie',cookie(''))
    return json({})
   }
   if(host&&req.url==='/desk'){
    try{
     let inspection
     if(data.action==='preview-plan')return json(taskPlan(data))
     if(data.action==='preview-cron')return json(taskPlan({schedule:'cron',cron:data.cron}))
     if(data.action==='inspect-skydive'){
      if(panel||!desk.tasks.canDispatch||data.confirmed!==true)return fail()
      if(call||armed||owned||desk.tasks.submitting)return json({error:'请在空闲时检查文字入口'})
      try{inspection=testing?'模拟检查，未访问 Skydive':await inspectSkydive()}
      catch{return json({error:'未能读取 Skydive 控件，请核对系统授权及窗口状态'})}
     }else if(data.action==='dispatch'){
      if(panel||typeof data.enable!=='boolean'||data.confirmed!==true)return fail()
      if(data.enable){
       if(call||armed||owned)return json({error:'请在通话和待接听结束后启用'})
       const current=desk.tasks.list().find(t=>t.mode==='skydive'&&t.enabled)
       if((current?.id||null)!==data.active)return json({error:'任务列表已变化，请重新确认'})
       if(testing&&process.env.VC_TEST_PROMPTS!=='1')return fail()
      }
      desk.tasks.setDispatch(data.enable?(testing?async()=>{}:dispatchSkydive):undefined)
     }else if(data.action==='direct'){
      if(data.mode!=='off'&&(call||armed))return json({error:'请在空闲时设置自动接听'})
      desk.setDirect(data.device,data.mode,data.sink)
      if(call?.direct&&call.device===data.device)reset('host','revoked')
     }else if(data.action==='request-display'){
      if(call||armed)return json({error:'请先结束当前通话或待接听'})
      if(!testing&&!await requestDisplay())return json({error:'尚未获得主屏录制授权，请检查 macOS 提示。'})
     }else if(data.action==='revoke'){
      desk.revoke(data.device)
      if(call?.device===data.device||designated===data.device)reset('server','revoked')
     }else if(data.action==='notify'){
      desk.notify(data.device,'Mac 请求你查看进展')
     }else if(data.action){
      if(data.action==='create'&&(data.mode!=='skydive'||!schedules.includes(data.schedule)))return json({error:'请使用周期、定时或高级 Cron 创建提示词任务'})
      desk.tasks.change(data)
      if(data.action==='run')await desk.tasks.tick()
      showTaskIndicator()
     }
     return json({inspection,floating:!!floating&&floating.exitCode===null&&floating.signalCode===null,devices:desk.list(),tasks:desk.tasks.list(),dispatch:desk.tasks.canDispatch,relay:!!relay})
    }catch(e){return json({error:e.message})}
   }
   if(host&&req.url==='/diagnostics')return json({report:call?.report||previous?.report})
   if(req.url==='/status'&&previous&&id===previous.id&&(host||auth===id)){
    return json({ended:previous.report.ended})
   }
   if(host&&req.url==='/shutdown'&&!call&&!armed){
    res.once('finish',()=>process.exit(0))
    return json({})
   }
   if(host&&req.url==='/microphone'){
    const m=mic.status();return json({...m,warning:warning||m.warning})
   }
   if(host&&req.url==='/arm-device'&&!call&&!armed){
    if(!desk.device(data.device)||![5,15,30].includes(data.minutes))return fail()
    reset()
    if(owned)return fail()
    designated=data.device;armed=true;expires=Date.now()+data.minutes*60000
    return json({invite,expires})
   }
   if(host&&req.url==='/arm'&&!call&&!armed){
    reset()
    if(owned||!mic.status().available)return fail()
    armed=true
    return json({invite})
   }
   const valid=typeof sdp==='string'&&sdp.startsWith('v=0')
   if(!host&&req.url==='/dial'){
    const trusted=data.redial===true&&device
    if(call||!valid||Date.now()>expires)return fail()
    if(designated?(!trusted||device.id!==designated):trusted?armed:auth!==invite)return fail()
    const now=Date.now()
    call={id:token(),auto:armed?invite:null,pin:String(randomInt(100000,1000000)),offer:sdp,created:now,host:now,phone:now}
    call.device=device?.id
    if(trusted&&!armed&&device.direct){
     call.direct={...device.direct}
     if(!testing&&Date.now()-lastConsole>5000){
      try{run('open',['-a','Google Chrome',local+'/#'+admin],{timeout:3000})}
      catch{console.warn('请手动打开 Mac 控制台')}
     }
    }
    call.requestTrust=!device&&!armed&&data.remember===true
    call.toolId=token()
    call.messages=[]
    call.seq=0
    call.candidates={host:[],phone:[]}
    call.allowPreview=allowPreview===true
    call.report=startReport(now)
    event(call.report,'server','offer')
    if(call.direct)event(call.report,'server','trusted-direct')
    invite=null;qr=null
    return json({id:call.id,pin:call.pin,privateAddress:tls?ip:undefined})
   }
   if(host&&req.url==='/status'){
    lastConsole=Date.now()
    if(!call){
     if(designated)return json({idle:true,designated:true,invite,expires})
     if(known===invite)return json({idle:true})
     const link=remote+'/#'+invite
     qr??='data:image/png;base64,'+run('.local/qr',[link]).toString('base64')
     return json({idle:true,invite,link,qr,expires,ended:previous?.report.ended,fingerprint:new X509Certificate(credentials.cert).fingerprint256})
    }
    call.host=Date.now()
    // A dial may arrive while the asynchronous text helper owns the launcher.
    // Keep the offer pending until it exits, before the host can auto-answer.
    if(!call.answer&&desk.tasks.submitting)return json({idle:true})
    const same=id===call.id
    if(same){
     observe(call.report,side,metrics)
     if(call.direct&&desk.device(call.device)){
      if(call.sky==='on'&&metrics?.playback==='playing')call.voiceReady=true
      launchAssistant(call)
     }
    }
    return json({id:call.id,inProgress:!!call.answer,direct:call.direct,sky:call.sky,confirmed:call.confirmed,auto:call.auto,designated:!!designated,requestTrust:call.requestTrust,device:desk.device(call.device)?.name,pin:call.pin,offer:same?undefined:call.offer,ice:same?exchange(call,side,ice):undefined,
     preview:same&&previewStatus(call,side,preview)})
   }
   if(host&&req.url==='/refresh'&&!call){reset();return json({})}
   if(!call||id!==(panel?call.toolId:call.id)||(!host&&auth!==call.id))return fail()
   if(host&&req.url==='/display'&&call.direct&&desk.device(call.device)){
    const current=call
    if(!current.display){
     current.display=displaySource(testing,reason=>{
      if(call===current)reset('server',reason)
     })
     event(current.report,'server','main-display')
    }
    const frame=current.display
    if(!frame.image||frame.seq===after){res.writeHead(204);return res.end()}
    res.writeHead(200,{'Content-Type':'image/jpeg','X-Frame':frame.seq,'X-Content-Type-Options':'nosniff'})
    return res.end(frame.image)
   }
   if(!host&&req.url==='/frame'){
    const frame=call.preview
    if(!frame)return fail()
    if(!frame.image||frame.seq===after){res.writeHead(204);return res.end()}
    res.writeHead(200,{'Content-Type':'image/jpeg','X-Frame':frame.seq,'X-Content-Type-Options':'nosniff'})
    return res.end(frame.image)
   }
   if(host&&req.url==='/reply'&&call.answer){
    if(call.messages.length>=8)return fail(429)
    call.messages.push({...message(data.kind,data.text,data.drawing),seq:++call.seq})
    return json({seq:call.seq})
   }
   if(req.url==='/end'){
    if(!panel)observe(call.report,side,metrics)
    reset(side,panel?'hangup':reason)
    return json({})
   }
   if(host&&req.url==='/answer'&&valid&&!call.answer){
    if(desk.tasks.submitting)return fail(409)
    if(call.direct&&(!desk.device(call.device)||!call.display?.image||autoInput||data.returnAudio||
       routed!==(call.direct.mode==='voice')))return fail()
    if(designated&&(autoInput||data.returnAudio))return fail()
    if(call.auto&&!designated&&(!autoInput||!routed))return json({error:'自动接听需要 BlackHole 2ch'})
    if(autoInput===true&&routed===true){
     try{mic.activate()}catch(e){return json({error:e.message})}
    }
    if(call.auto&&!designated){
     try{
      const result=startVoice()
      if(result==='busy'){owned=false;return json({error:'请先关闭现有 Skydive 语音'})}
      if(result!=='on')throw Error()
     }catch{return json({error:'无法确认 Skydive 监听，请检查辅助功能与自动化权限'})}
    }
    if(call.requestTrust&&data.approve===true){
     const grant=desk.remember(data.name)
     call.device=grant.id;call.grant=grant.key
    }
    call.returnAudio=data.returnAudio===true
    event(call.report,'server','answer')
    call.answer=sdp;call.routed=routed===true
    call.allowPreview=call.allowPreview&&allowPreview===true&&routed===false&&!call.auto&&!call.direct&&!call.returnAudio
    return json({allowPreview:call.allowPreview})
   }
   if(!host&&req.url==='/status'){
    call.phone=Date.now()
    observe(call.report,side,metrics)
    if(call.answer&&known&&!call.acknowledged){
     call.acknowledged=true
     event(call.report,'phone','answer-applied')
    }
    if(call.grant){
     if(device?.id===call.device)delete call.grant
     else res.setHeader('Set-Cookie',cookie(call.grant))
    }
    if(Number.isSafeInteger(data.ack)&&data.ack<=call.seq&&data.ack>(call.confirmed||0)){
     call.confirmed=data.ack
     call.messages=call.messages.filter(m=>m.seq>data.ack)
    }
    return json({mode:call.direct?.mode,sky:call.sky==='on'&&!call.voiceReady?undefined:call.sky,routed:call.routed,returnAudio:call.returnAudio,remembered:!!call.device,messages:call.messages,answer:known?undefined:call.answer,ice:exchange(call,side,ice),
     allowPreview:call.allowPreview,preview:previewStatus(call,side,preview)})
   }
   fail()
  }catch{fail(400)}
 }
}
https.createServer(credentials,handler(false)).listen(18443,ip)
http.createServer(handler(true)).listen(18787,'127.0.0.1',()=>{
 const url=local+'/#'+admin
 if(!testing&&(!process.env.NO_OPEN||process.env.VC_MENU==='1'))floating=startFloating(toolToken)
 if(process.env.VC_MENU==='1'){
  let last
  function status(){
   const label=call?(call.answer?'通话中':'来电等待接听'):armed?'正在采集 · 等待接听':'服务运行中'
   const message=label+' · '+desk.tasks.list().filter(t=>t.enabled).length+' 项任务'
   if(message!==last){console.log('STATUS '+message);last=message}
  }
  status();setInterval(status,1000)
  createInterface({input:process.stdin}).on('close',()=>process.exit(0)).on('line',command=>{
   if(command==='end'&&(call||armed))reset('host','hangup')
   if(command==='open'){
    const active=Date.now()-lastConsole<5000
    try{run('open',['-a','Google Chrome',...(active?[]:[url])])}catch{console.error('无法打开控制台')}
   }
   status()
  })
  return
 }
 console.log('Mac 控制台（仅本机） '+url)
 console.log('手机端 '+remote+'  证书 SHA256 '+new X509Certificate(credentials.cert).fingerprint256)
 if(!process.env.NO_OPEN)run('open',['-a','Google Chrome',url])
})
