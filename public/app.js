import {iceExchange,sampleVideo,reasons} from './connection.js'
import {hostDesk,phoneDesk} from './desk.js'
import {mainDisplay} from './display.js'
import {startPreview} from './preview.js'
const $=id=>document.getElementById(id)
const host=location.port==='18787'
let direct,sky,displayController
const canSpeak=()=>routed&&(!direct||sky==='on')
let savedPhone=false,deviceArm=false,desk,returning=false,replyAudio,leaving=false
let auth=location.hash.slice(1), id, known, link, pc, stream, offer, answered=false, busy=false, last=Date.now(), audio, stopped=false, routed=false, armed, preparing=false
if(host){
 auth=auth||sessionStorage.getItem('host')
 if(auth)sessionStorage.setItem('host',auth)
}
history.replaceState(null,'','/')
window.addEventListener('hashchange',()=>{if(location.hash)location.reload()})
const show=(el,on=true)=>$(el).hidden=!on
const say=(el,msg)=>$(el).textContent=msg
const state=msg=>say('state','●　'+msg)
const info=msg=>say('info',msg)
let levelTimer,reconnectTimer,connectTimer,expires,ice,statsTimer,frameTimer,frameSeen=false
let previewAllowed=false,previewRequested=false,stopPreview,previewTimer,everConnected=false
const metrics={localCandidates:0,added:0,rejected:0,iceErrors:0,statsErrors:0}
const outcome=({side,reason})=>({host:'Mac',phone:'手机',server:'服务端'})[side]+' · '+reasons[reason]
function summary(report){
 if(!report)return '暂无通话记录'
 const {host:mac,phone,ended}=report
 const video={attached:'已收到视频轨道',blocked:'播放受阻',playing:'正在播放，等待首帧',frame:'已显示首帧','waiting-frame':'仍未显示首帧'}
 const count=n=>n==null?'未上报':n+' 帧'
 if(report.events.some(e=>e.detail==='https-preview')){
  return [ended?outcome(ended):'HTTPS 备用画面','Mac 上传 '+count(mac.previewSent),
   '手机绘制 '+count(phone.previewDisplayed),'WebRTC 发送 '+count(mac.framesSent)].join(' · ')
 }
 return [ended?outcome(ended):'通话诊断中','Mac 发送 '+count(mac.framesSent),
  '手机解码 '+count(phone.framesDecoded),video[phone.video]||'尚无播放反馈', '音频包 手机发 '+(phone.audioPacketsSent??'—')+' / Mac 收 '+(mac.audioPacketsReceived??'—')+' · Mac 发 '+(mac.audioPacketsSent??'—')+' / 手机收 '+(phone.audioPacketsReceived??'—')].join(' · ')
}
let loadingReport=false
async function refreshReport(){
 if(!host||!$('diagnostics').open||loadingReport||stopped)return
 loadingReport=true
 try{
  const {report}=await api('diagnostics')
  say('outcome',summary(report))
  say('report',report?JSON.stringify(report,null,2):'')
 }catch{say('outcome','暂时无法读取诊断')}
 finally{loadingReport=false}
}
if(host){
 show('diagnostics')
 $('diagnostics').ontoggle=refreshReport
 setInterval(refreshReport,2000)
}
function countdown(){
 if(!expires)return
 const t=Math.max(0,Math.ceil((expires-Date.now())/1000))
 say('expiry',t?Math.floor(t/60)+' 分 '+String(t%60).padStart(2,'0')+' 秒':'已过期')
}
if(host)setInterval(countdown,1000)
$('role').textContent=host?'Mac 主机':'呼叫端'
async function api(path,data={}){
 const r=await fetch('/'+path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({auth,id,...data}),signal:AbortSignal.timeout(15000)})
 if(!r.ok)throw Error('邀请已失效或通话已结束')
 return r.json()
}
function mute(){
 if(!host&&stream)stream.getAudioTracks().forEach(t=>t.enabled=false)
 if(!host){metrics.talk='muted';if(replyAudio)replyAudio.muted=false;desk?.talk(false)}
 clearInterval(levelTimer);show('level',false)
 $('talk').classList.remove('active');say('talk','按住说话')
}
function end(msg='通话已结束',reason='hangup',notify=true){
 if(stopped)return
 stopped=true;mute()
 clearTimeout(previewTimer)
 stopPreview?.()
 displayController?.abort()
 clearTimeout(reconnectTimer);clearTimeout(connectTimer);clearTimeout(frameTimer);clearInterval(statsTimer)
 if((id||armed)&&notify)fetch(id?'/end':'/refresh',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({auth,id,reason,metrics}),keepalive:true}).catch(()=>{})
 stream?.getTracks().forEach(t=>t.stop())
 pc?.close()
 if(audio){audio.pause();audio.srcObject=null}
 if(replyAudio){replyAudio.pause();replyAudio.srcObject=null}
 if(host&&desk){desk.call(null,false);show('toolbox',false);show('orb',false)}
 if(!host&&desk){if(leaving)desk.dispose();else desk.end()}
 $('screen').srcObject=null
 for(const k of ['screen','preview','viewer','controls','route','pair','autoState','approval','join','workspace'])show(k,false)
 state('已断开');say('title',msg);say('pin','');info('')
 say('hint',host?(direct?(reason==='revoked'?'已结束主屏共享，自动接听授权已关闭或失效':'已结束主屏共享，设备自动接听设置保留'):armed?'已结束自动接听，请检查是否有未完成任务':'请在 Skydive 中停止任务并静音'):savedPhone?'已记住设备，可重新呼叫':'请重新扫描 Mac 上的二维码')
 if(host&&(id||armed))setTimeout(()=>location.reload(),3500)
}
window.addEventListener('pagehide',()=>{leaving=true;if(stopped&&!host)desk?.dispose();end('已退出','pagehide')})
window.addEventListener('pageshow',e=>{if(e.persisted)location.reload()})
$('end').onclick=()=>end()
let sampling=false
function requestPreview(){
 if(stopped||stopPreview||previewRequested||!previewAllowed||frameSeen||routed||armed)return
 previewRequested=true
 state('正在切换到局域网备用画面')
}
function usePreview(){
 if(stopped||stopPreview||!previewAllowed||routed||armed)return
 clearTimeout(previewTimer);clearTimeout(connectTimer);clearTimeout(reconnectTimer)
 clearTimeout(frameTimer);clearInterval(statsTimer)
 mute()
 if(host)desk.call(id,true)
 if(!host)stream?.getTracks().forEach(t=>t.stop())
 pc.onconnectionstatechange=pc.oniceconnectionstatechange=pc.onsignalingstatechange=pc.onicegatheringstatechange=null
 pc.ontrack=pc.onicecandidate=null
 for(const t of $('screen').srcObject?.getTracks()||[])t.onended=t.onunmute=null
 $('screen').onpause=$('screen').onplaying=$('screen').ontimeupdate=null
 $('screen').srcObject=null
 pc.close();ice=undefined
 show('screen',false);show('resume',false);show('talk',false)
 say('pin','');say('title',host?'正在共享':'等待备用画面')
 state('HTTPS 备用画面 · 仅看画面')
 say('hint','使用本机局域网服务传输，不含声音')
 info('低帧率模式 · 仅在当前通话内传输')
 stopPreview=startPreview({host,stream,canvas:$('preview'),auth,id,metrics,
  onFrame(){
   show('viewer');show('preview');show('full')
   state('通话中 · HTTPS 备用画面')
  },
  onFailure:()=>end('无法继续传输备用画面','preview')
 })
}
async function sample(){
 if(sampling||stopped)return
 sampling=true
 try{
  Object.assign(metrics,sampleVideo(await pc.getStats(),host))
  if(!host&&metrics.talk==='speaking'&&metrics.inputLevel!=null&&!stopped){
   $('level').value=metrics.inputLevel;show('level')
  }
 }
 catch{metrics.statsErrors++}
 finally{sampling=false}
}
function updateAssistant(value){
 if(!direct)return
 sky=value
 const label={opened:'已请求打开 Skydive',on:'Skydive 正在监听 · 挂断后停止本次语音',
  busy:'Skydive 已在使用，未接管语音',failed:'Skydive 启动失败，请检查 Mac 上的授权'}
 show('autoState')
 say('autoState','自动接听 · 主显示器 · '+(label[sky]||'等待手机首帧后打开 Skydive'))
 if(host&&audio&&sky==='on'&&audio.muted){
  if(!audio.srcObject)return end('没有手机语音轨道','audio')
  audio.muted=false
  audio.play().then(()=>{
   if(!stopped)metrics.playback='playing'
  }).catch(()=>end('浏览器阻止了自动播放，已停止本次通话','audio'))
 }
 if(!host){
  show('talk',canSpeak()&&everConnected)
  if(everConnected)info(canSpeak()?'按住说话，松开静音':'仅看画面')
 }
}
function peer(){
 pc=new RTCPeerConnection({iceServers:[]})
 ice=iceExchange(pc,metrics,host?undefined:location.hostname)
 statsTimer=setInterval(sample,1000)
 pc.onicecandidateerror=()=>metrics.iceErrors++
 const observe=()=>Object.assign(metrics,{ice:pc.iceConnectionState,gathering:pc.iceGatheringState,
  signaling:pc.signalingState,connection:pc.connectionState||'unavailable'})
 observe()
 pc.onsignalingstatechange=pc.onicegatheringstatechange=observe
 const connectionChanged=()=>{
  if(stopped||stopPreview)return
  observe()
  const status=pc.connectionState||pc.iceConnectionState
  if(status==='disconnected'){
   mute();state('网络中断，正在重连')
   $('talk').disabled=true
   reconnectTimer??=setTimeout(()=>end('连接已断开，请重新扫码','disconnected'),8000)
   return
  }
  if(status==='failed'&&previewAllowed&&!everConnected&&!frameSeen)return requestPreview()
  if(['failed','closed'].includes(status))return end('媒体连接失败，请查看 Mac 连接诊断',status)
  if(status==='connected'||status==='completed'){
   everConnected=true
   clearTimeout(reconnectTimer);reconnectTimer=undefined;clearTimeout(connectTimer)
   $('talk').disabled=false
   state(!host&&!frameSeen?'已连接，等待首帧':'通话中');say('pin','');say('title','正在共享')
   if(host)desk.call(id,true)
   updateAssistant(sky)
   const path=armed&&!deviceArm?'Skydive 正在监听 · 挂断将关闭语音':routed?'手机语音送往所选声卡，请确认 Skydive 已在监听':'手机语音未送往 Mac 声卡'
   say('hint',path+(returning?' · 正在回传共享源声音':' · 无共享源声音回传'))
   if(!host){
    show('talk',canSpeak())
    info((canSpeak()?'按住说话，松开静音':returning?'手机静音':'仅看画面')+(returning?' · Mac 声音已启用':''))
    playScreen()
   }
  }
 }
 pc.onconnectionstatechange=connectionChanged
 pc.oniceconnectionstatechange=()=>pc.connectionState?observe():connectionChanged()
 return pc
}
function watchConnection(){
 if(!host&&previewAllowed&&!stopped&&!frameSeen)previewTimer=setTimeout(requestPreview,7000)
 if(!stopped&&!frameSeen&&!['connected','completed'].includes(pc.connectionState||pc.iceConnectionState))
  connectTimer=setTimeout(()=>end('媒体连接超时，请查看 Mac 连接诊断','timeout'),20000)
}
async function playScreen(){
 const video=$('screen')
 if(stopped||!video.srcObject)return
 try{await video.play();if(!stopped&&frameSeen)show('resume',false)}
 catch{if(!stopped&&!stopPreview&&video.paused){metrics.video='blocked';show('resume')}}
}
$('resume').onclick=playScreen
async function listen(){
 if(stopped||!replyAudio)return
 try{await replyAudio.play();show('listen',false);metrics.playback='playing'}
 catch{show('listen');metrics.playback='blocked'}
}
$('listen').onclick=listen
function receiveScreen({track}){
 if(track.kind==='audio'){
  if(!returning||stopped)return
  replyAudio=new Audio()
  replyAudio.srcObject=new MediaStream([track])
  track.onended=()=>{show('listen',false);info('Mac 声音回传已结束')}
  listen()
  return
 }
 if(stopped||track.kind!=='video')return
 const video=$('screen')
 // Inline autoplay may wait for visibility. Do not wait for playback or
 // a separate connectionState notification before revealing the player.
 show('viewer');show('screen');show('full')
 video.muted=true;video.playsInline=true
 video.srcObject=new MediaStream([track])
 metrics.video='attached'
 const firstFrame=()=>{
  if(stopped||stopPreview||frameSeen||video.paused||!video.videoWidth)return
  frameSeen=true;previewRequested=false
  clearTimeout(previewTimer);clearTimeout(frameTimer);clearTimeout(connectTimer)
  Object.assign(metrics,{video:'frame',width:video.videoWidth,height:video.videoHeight})
  show('resume',false)
  if(!reconnectTimer)state('通话中')
  sample()
 }
 video.onplaying=()=>{
  if(frameSeen)return
  metrics.video='playing'
  if(video.requestVideoFrameCallback)video.requestVideoFrameCallback(firstFrame)
 }
 video.ontimeupdate=()=>{if(video.currentTime>0)firstFrame()}
 video.onpause=()=>{if(!stopped)show('resume')}
 track.onunmute=playScreen
 track.onended=()=>end('共享已停止','track')
 frameTimer=setTimeout(()=>{
  if(stopped||frameSeen)return
  if(metrics.video!=='blocked')metrics.video='waiting-frame'
  if(!reconnectTimer)state('未显示首帧，可点播放画面重试')
  show('resume')
 },5000)
 playScreen()
}
async function capture(request){
 const s=await request
 if(stopped){s.getTracks().forEach(t=>t.stop());throw Error('已取消')}
 stream=s
 stream.getTracks().forEach(t=>t.onended=()=>end('共享已停止','track'))
}
$('dial').onclick=async()=>{
 desk.unlock()
 show('dial',false);show('end');state('正在拨号')
 if(!navigator.mediaDevices?.getUserMedia)return end('请在 Safari 或 Chrome 中打开可信 HTTPS 页面','setup')
 try{
  await capture(navigator.mediaDevices.getUserMedia({audio:true}))
 }catch(e){
  if(stopped)return
  state('麦克风不可用')
  say('hint',e.name==='NotAllowedError'?'请在浏览器的网站设置中允许麦克风，然后重试。若系统拒绝权限，请检查证书信任。':'请检查麦克风是否被其他应用占用，再点重试。')
  show('end',false);say('dial','重试拨号');show('dial')
  return
 }
 try{
  mute()
  show('join',false)
  peer()
  pc.ontrack=receiveScreen
  pc.addTransceiver('video',{direction:'recvonly'})
  pc.addTransceiver(stream.getAudioTracks()[0],{direction:'sendrecv'})
  const sdp=await ice.describe(await pc.createOffer())
  if(stopped)return
  const result=await api('dial',{sdp,redial:!auth&&savedPhone,remember:$('remember').checked,allowPreview:typeof createImageBitmap==='function'})
  id=auth=result.id;last=Date.now()
  if(result.privateAddress)ice.setAddress(result.privateAddress)
  if(stopped){await api('end');return}
  say('pin',result.pin);state('等待接听');say('hint','自动接听会启动 Skydive，请稍候。手动接听请核对六位码。')
 }catch(e){end(e.message,'setup')}
}
let micReady=false
const usesBlackHole=()=>/^BlackHole 2ch\b/i.test($('sink').selectedOptions[0]?.text)
function updateSwitch(){
 show('switchInput',micReady&&usesBlackHole())
 if(!micReady||!usesBlackHole())$('automatic').checked=false
}
async function checkMic(){
 try{
  const m=await api('microphone')
  micReady=m.available
  show('driver',!m.installed&&!m.available)
  say('micStatus',m.warning||(m.available?(m.selected?'BlackHole 2ch 已是默认输入':'BlackHole 2ch 已就绪 · 点检测声卡选择输出'):m.installed?'驱动已安装，尚未加载。请重启 Mac 后再检查':'未安装虚拟麦克风'))
 }catch{micReady=false;say('micStatus','无法读取 Mac 输入设备')}
 updateSwitch()
}
$('checkMic').onclick=checkMic
$('sink').onchange=updateSwitch
$('devices').onclick=async()=>{
 try{
  let devices=await navigator.mediaDevices.enumerateDevices()
  if(!devices.some(d=>d.kind==='audiooutput'&&d.label&&d.deviceId!=='default')){
   const mic=await navigator.mediaDevices.getUserMedia({audio:true})
   mic.getTracks().forEach(t=>t.stop())
   devices=await navigator.mediaDevices.enumerateDevices()
  }
  $('sink').length=1
  for(const d of devices)if(d.kind==='audiooutput'&&d.deviceId!=='default'&&/BlackHole|Loopback/i.test(d.label))
   $('sink').add(new Option(d.label,d.deviceId))
  if($('sink').length>1){$('sink').selectedIndex=1;info('请把 Mac 输入设为同一虚拟设备，打开 Skydive 语音模式')}
  else info('未检测到虚拟声卡。可手动选择外放做声学演示，周围的人能听到手机语音。')
  for(const d of devices)if(d.kind==='audiooutput'&&d.deviceId!=='default'&&/MacBook|Built-in|内建/i.test(d.label)&&!/BlackHole|Loopback/i.test(d.label))
   $('sink').add(new Option('外放演示 · '+d.label,d.deviceId))
  const bh=[...$('sink').options].find(o=>/^BlackHole 2ch\b/i.test(o.text))
  if(bh){bh.selected=true;info('可勾选自动切换输入，接通后再打开 Skydive 语音模式')}
  await checkMic()
 }catch(e){info(e.message)}
}
const share=(withSound=false)=>capture(navigator.mediaDevices.getDisplayMedia({video:{frameRate:{ideal:15,max:24},width:{ideal:1600}},audio:withSound}))
async function armDevice(device,minutes){
 if(id||stopped||armed||preparing)return
 preparing=true;show('pair',false);show('route',false);state('准备共享')
 try{
  await share()
  const result=await api('arm-device',{device,minutes})
  armed=result.invite;deviceArm=true;expires=result.expires
  $('automatic').checked=false
  show('end');say('end','取消待接听')
  show('window',false)
  state('可信设备自动接听已开启');say('title','等待指定手机来电')
  say('hint','正在采集屏幕 · 仅限一次 · '+new Date(expires).toLocaleTimeString()+' 到期')
  info('不会自动启动 Skydive 或切换输入。')
 }catch(e){
  stream?.getTracks().forEach(t=>t.stop());stream=null
  show('pair');show('route');info(e.message);state('未开启自动接听')
 }finally{preparing=false}
}
$('arm').onclick=async()=>{
 if(id||armed||preparing||stopped)return
 preparing=true;show('pair',false);show('route',false);state('准备共享')
 try{
  await share()
  await $('devices').onclick()
  if(!micReady||!usesBlackHole())throw Error('请允许 Chrome 麦克风权限并检查 BlackHole 2ch')
  if(stopped||id)throw Error('来电状态已变化，请重试')
  armed=(await api('arm')).invite
  $('automatic').checked=true
  show('arm',false);show('refresh',false);show('shutdown',false);show('end');say('end','取消待接听')
  say('policy','持有本次二维码的设备将直接接通 · 仅限一次')
  info('屏幕采集已开启，接通后才传输画面并开启 Skydive')
 }catch(e){
  stream?.getTracks().forEach(t=>t.stop());stream=null
  if(!stopped){show('pair',!id);show('route');info(e.message);state('未开启自动接听')}
 }finally{preparing=false}
}
$('accept').onclick=async()=>{
 const sink=direct?direct.sink:$('sink').value
 const autoInput=!direct&&micReady&&usesBlackHole()&&$('automatic').checked
 routed=!!sink
 show('accept',false);show('route',false);state('正在接通');info('')
 try{
  show('approval',false)
  const requestAudio=!direct&&!armed&&$('returnAudio').checked
  if(direct){
   displayController=new AbortController()
   await capture(mainDisplay(auth,id,displayController.signal,()=>end('主屏采集已停止','display')))
  }else if(!armed)await share(requestAudio)
  const sound=stream.getAudioTracks()[0]
  returning=!!(requestAudio&&sound)
  if(!requestAudio)stream.getAudioTracks().forEach(t=>t.stop())
  if(requestAudio&&!sound)info('未获得共享源音轨，本次没有声音回传。')
  if(returning){
   say('title','正在共享画面和声音')
   sound.onended=()=>{returning=false;info('声音回传已停止')}
  }
  metrics.video='captured'
  if(routed){
    audio=new Audio()
    if(direct)audio.muted=true
    await audio.setSinkId(sink)
    navigator.mediaDevices.ondevicechange=async()=>{
     if(!(await navigator.mediaDevices.enumerateDevices()).some(d=>d.deviceId===sink))end('虚拟声卡已断开','audio')
    }
  }
  if(stopped)return
  peer()
  pc.ontrack=e=>{
   if(!audio||e.track.kind!=='audio')return
   audio.srcObject=new MediaStream([e.track])
   audio.onplaying=()=>{if(!audio.muted)metrics.playback='playing'}
   audio.onpause=()=>{if(direct&&!stopped&&!audio.muted)end('语音播放已暂停，结束本次通话','audio')}
   audio.play().catch(()=>end('无法播放远端语音','audio'))
  }
  await pc.setRemoteDescription({type:'offer',sdp:offer})
  pc.addTrack(stream.getVideoTracks()[0])
  if(returning)pc.addTrack(sound)
  const sdp=await ice.describe(await pc.createAnswer())
  if(stopped)return
  const result=await api('answer',{sdp,routed,autoInput,returnAudio:returning,approve:$('approve').checked,name:$('label').value,allowPreview:!returning&&!routed&&!armed})
  if(result.error)throw Error(result.error)
  previewAllowed=result.allowPreview
  desk()
  watchConnection()
  if(direct)updateAssistant(sky)
  if(autoInput)info(armed?'已切换至 BlackHole 2ch':'系统输入已设为 BlackHole 2ch · 挂断前请先静音 Skydive')
 }catch(e){
  if(direct&&e.message==='display')return end('无法采集主屏，请检查 macOS 录屏授权','display')
  end(e.message,'setup')
 }
}
$('talk').onpointerdown=e=>{
 if(!canSpeak()||stopped||!e.isPrimary||e.button!==0)return
 e.preventDefault();$('talk').setPointerCapture(e.pointerId)
 stream.getAudioTracks()[0].enabled=true
 metrics.talk='speaking'
 clearInterval(levelTimer);levelTimer=setInterval(sample,200)
 if(replyAudio)replyAudio.muted=true
 desk.talk(true)
 $('talk').classList.add('active');say('talk','松开静音')
}
for(const name of ['pointerup','pointercancel','lostpointercapture'])$('talk').addEventListener(name,mute)
window.addEventListener('blur',mute)
document.addEventListener('visibilitychange',mute)
$('full').onclick=()=>{
 const viewer=$('viewer'),zoom=viewer.classList.toggle('zoom')
 say('full',zoom?'还原':'放大')
 viewer.scrollLeft=(viewer.scrollWidth-viewer.clientWidth)/2
 viewer.scrollTop=(viewer.scrollHeight-viewer.clientHeight)/2
}
$('copy').onclick=async()=>{await navigator.clipboard.writeText(link);info('已复制一次性邀请，请只发给自己的设备')}
$('refresh').onclick=()=>api('refresh').catch(e=>info(e.message))
$('shutdown').onclick=async()=>{
 try{
  await api('shutdown')
  end('服务已关闭','closed',false)
  say('hint','双击「启动通话.command」可再次启动')
 }catch(e){info(e.message)}
}
async function poll(){
 if(stopped||busy||preparing||(!host&&!id))return
 busy=true
 try{
  const x=await api('status',{ack:host?undefined:desk.ack,known:host?known:answered,ice:ice?.request(),metrics:id?metrics:undefined,preview:previewRequested})
  if(stopped||preparing)return
  last=Date.now()
  if(id&&x.ended)return end(outcome(x.ended),x.ended.reason,false)
  if(host){
   if(x.designated&&x.idle){
    if(!deviceArm||x.invite!==armed)return end('请回到预选屏幕的控制台','unknown',false)
    return
   }
   if(deviceArm&&!x.designated&&!id)return end('自动接听已结束','unknown',false)
   if(id&&x.id!==id)return end('通话会话已结束，原因未知','unknown',false)
   if(x.confirmed)desk.confirm(x.confirmed)
   if(x.sky&&x.sky!==sky)updateAssistant(x.sky)
   if(x.id&&!id){
    if(x.inProgress||x.auto&&!armed)return end('通话由其他控制台管理','unknown',false)
    id=x.id;desk.call(id,false);offer=x.offer;show('pair',false);$('qr').removeAttribute('src')
    if(x.direct){
     direct=x.direct
     show('window',false);show('end');show('route',false)
     say('title','自动接听 '+x.device)
     say('hint','正在准备共享整个主显示器')
     updateAssistant()
     void $('accept').onclick()
     return
    }
    if(armed||x.auto){
     if(!armed||armed!==x.auto)return end('自动接听码已变化','setup')
     say('end','挂断');say('title',deviceArm?'正在接听可信手机':'正在开启 Skydive')
     void $('accept').onclick()
     return
    }
    show('approval',x.requestTrust)
    show('window',false)
    say('pin',x.pin);state('收到来电');say('title',x.device?'接听 '+x.device+'？':'接听这台设备？')
    say('hint','请确认手机显示相同号码，再选择共享内容')
    show('accept');show('end');show('route')
   }else if(x.qr){
    if(armed&&armed!==x.invite)return end('自动接听码已过期','unknown',false)
    known=x.invite;link=x.link;$('qr').src=x.qr;show('pair');show('route',!armed)
    expires=x.expires;countdown()
    say('endpoint',new URL(link).host+' · 核对证书')
    say('fingerprint',x.fingerprint)
    if(armed){state('自动接听已开启');say('title','请用手机扫码拨号');return}
    state('等待来电');say('title','拨给这台 Mac');say('hint',x.ended?'上次通话 · '+outcome(x.ended):'')
   }
  }else if(x.answer&&!answered){
   previewAllowed=x.allowPreview
   if(x.mode)direct={mode:x.mode}
   routed=x.routed;returning=x.returnAudio;savedPhone=x.remembered;state('正在接通')
   try{await pc.setRemoteDescription({type:'answer',sdp:x.answer})}
   catch{return end('无法应用接听信息','answer')}
   answered=true
   watchConnection()
  }
  if(!host){desk.receive(x.messages);if(x.sky&&x.sky!==sky)updateAssistant(x.sky)}
  if(x.preview)return usePreview()
  if(!stopped)await ice?.accept(x.ice)
 }catch(e){
  if(e.message.includes('结束'))end(e.message,'signal',false)
  else if(Date.now()-last>10000)end('信令连接中断','signal')
 }
 finally{busy=false}
}
async function initialize(){
 if(host){
  if(!auth)return end('请用完整邀请链接打开','setup',false)
  desk=hostDesk(api,armDevice,()=>!id&&!armed&&!preparing&&!stopped,()=>end())
  checkMic()
 }else{
  desk=phoneDesk(api)
  try{savedPhone=await desk.refresh()}catch{if(!auth)return end('暂时无法连接 Mac，请稍后刷新','signal',false)}
  if(!auth&&!savedPhone)return end('请扫描 Mac 上的二维码','setup',false)
  show('join',!savedPhone)
  if(savedPhone&&!auth)say('dial','呼叫我的 Mac')
  show('dial');state('准备就绪');say('hint','接通前会请求麦克风权限，默认静音')
 }
 poll();setInterval(poll,850)
}
if(host&&auth&&navigator.locks){
 const fingerprint=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(auth))
 navigator.locks.request('vcpc-console-'+new Uint8Array(fingerprint).join('-'),{ifAvailable:true},async lock=>{
  if(!lock)return end('控制台已在其他标签页打开','unknown',false)
  const released=new Promise(resolve=>window.addEventListener('pagehide',resolve,{once:true}))
  await initialize()
  await released
 })
}else initialize()
