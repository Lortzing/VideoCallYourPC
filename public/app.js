const $=id=>document.getElementById(id)
const host=location.port==='18787'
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
const sleep=ms=>new Promise(r=>setTimeout(r,ms))
let reconnectTimer,connectTimer,expires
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
 $('talk').classList.remove('active');say('talk','按住说话')
}
function end(msg='通话已结束',notify=true){
 if(stopped)return
 stopped=true;mute()
 clearTimeout(reconnectTimer);clearTimeout(connectTimer)
 if((id||armed)&&notify)fetch(id?'/end':'/refresh',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({auth,id}),keepalive:true}).catch(()=>{})
 stream?.getTracks().forEach(t=>t.stop())
 pc?.close()
 if(audio){audio.pause();audio.srcObject=null}
 $('screen').srcObject=null
 for(const k of ['screen','viewer','controls','route','pair'])show(k,false)
 state('已断开');say('title',msg);say('pin','');info('')
 say('hint',host?(armed?'已结束自动接听，请检查是否有未完成任务':'请在 Skydive 中停止任务并静音'):'请重新扫描 Mac 上的二维码')
 if(host&&(id||armed))setTimeout(()=>location.reload(),3500)
}
window.addEventListener('pagehide',()=>end('已退出'))
$('end').onclick=()=>end()
function peer(){
 pc=new RTCPeerConnection({iceServers:[]})
 pc.onconnectionstatechange=()=>{
  if(stopped)return
  if(pc.connectionState==='disconnected'){
   mute();state('网络中断，正在重连')
   $('talk').disabled=true
   reconnectTimer??=setTimeout(()=>end('连接已断开，请重新扫码'),8000)
   return
  }
  if(['failed','closed'].includes(pc.connectionState))return end('连接失败，请检查 Wi-Fi 是否允许设备互访')
  if(pc.connectionState==='connected'){
   clearTimeout(reconnectTimer);reconnectTimer=undefined;clearTimeout(connectTimer)
   $('talk').disabled=false
   state('通话中');say('pin','');say('title','正在共享')
   say('hint',armed?'Skydive 正在监听 · 挂断将关闭语音':routed?'语音已送往所选声卡，请确认 Skydive 已在监听':'仅共享画面，未向 Skydive 送音')
   if(!host){
    show('talk',routed);show('full');show('viewer');show('screen')
    info(routed?'按住说话，松开静音':'主机未启用虚拟麦克风')
    playScreen()
   }
  }
 }
 return pc
}
function watchConnection(){
 if(!stopped&&pc.connectionState!=='connected')connectTimer=setTimeout(()=>end('媒体连接超时，请检查 Wi-Fi 隔离或防火墙'),20000)
}
async function playScreen(){
 const video=$('screen')
 if(!video.srcObject)return
 try{await video.play();show('resume',false)}catch{if(!stopped)show('resume')}
}
$('resume').onclick=playScreen
async function describe(sdp){
 await pc.setLocalDescription(sdp)
 for(let n=0;n<60&&pc.iceGatheringState!=='complete';n++)await sleep(80)
 if(!pc.localDescription.sdp.includes('a=candidate:'))throw Error('未找到局域网地址')
 return pc.localDescription.sdp
}
async function capture(request){
 const s=await request
 if(stopped){s.getTracks().forEach(t=>t.stop());throw Error('已取消')}
 stream=s
 stream.getTracks().forEach(t=>t.onended=()=>end('共享已停止'))
}
$('dial').onclick=async()=>{
 show('dial',false);show('end');state('正在拨号')
 if(!navigator.mediaDevices?.getUserMedia)return end('请在 Safari 或 Chrome 中打开可信 HTTPS 页面')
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
  peer()
  pc.ontrack=e=>{$('screen').srcObject=new MediaStream([e.track]);e.track.onunmute=playScreen}
  pc.addTransceiver('video',{direction:'recvonly'})
  pc.addTransceiver(stream.getAudioTracks()[0],{direction:'sendonly'})
  const sdp=await describe(await pc.createOffer())
  if(stopped)return
  const result=await api('dial',{sdp})
  id=auth=result.id;last=Date.now()
  if(stopped){await api('end');return}
  say('pin',result.pin);state('等待接听');say('hint','自动接听会启动 Skydive，请稍候。手动接听请核对六位码。')
 }catch(e){end(e.message)}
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
const share=()=>capture(navigator.mediaDevices.getDisplayMedia({video:{frameRate:{ideal:15,max:24},width:{ideal:1600}},audio:false}))
$('arm').onclick=async()=>{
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
 const sink=$('sink').value
 const autoInput=micReady&&usesBlackHole()&&$('automatic').checked
 routed=!!sink
 show('accept',false);show('route',false);state('正在接通');info('')
 try{
  if(!armed)await share()
  if(routed){
    audio=new Audio()
    await audio.setSinkId(sink)
    navigator.mediaDevices.ondevicechange=async()=>{
     if(!(await navigator.mediaDevices.enumerateDevices()).some(d=>d.deviceId===sink))end('虚拟声卡已断开')
    }
  }
  peer()
  pc.ontrack=e=>{
   if(!audio)return
   audio.srcObject=new MediaStream([e.track])
   audio.play().catch(()=>end('无法播放远端语音'))
  }
  await pc.setRemoteDescription({type:'offer',sdp:offer})
  pc.addTrack(stream.getVideoTracks()[0])
  const result=await api('answer',{sdp:await describe(await pc.createAnswer()),routed,autoInput})
  if(result.error)throw Error(result.error)
  watchConnection()
  if(autoInput)info(armed?'已切换至 BlackHole 2ch':'系统输入已设为 BlackHole 2ch · 挂断前请先静音 Skydive')
 }catch(e){end(e.message)}
}
$('talk').onpointerdown=e=>{
 if(!routed||stopped||!e.isPrimary||e.button!==0)return
 e.preventDefault();$('talk').setPointerCapture(e.pointerId)
 stream.getAudioTracks()[0].enabled=true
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
  end('服务已关闭',false)
  say('hint','双击「启动通话.command」可再次启动')
 }catch(e){info(e.message)}
}
async function poll(){
 if(stopped||busy||preparing||(!host&&!id))return
 busy=true
 try{
  const x=await api('status',{known:host?known:answered})
  if(stopped||preparing)return
  last=Date.now()
  if(host){
   if(id&&x.id!==id)return end('对方已离开',false)
   if(x.id&&!id){
    id=x.id;offer=x.offer;show('pair',false);$('qr').removeAttribute('src')
    if(armed||x.auto){
     if(!armed||armed!==x.auto)return end('自动接听码已变化')
     say('end','挂断');say('title','正在开启 Skydive')
     await $('accept').onclick()
     return
    }
    say('pin',x.pin);state('收到来电');say('title','接听这台设备？')
    say('hint','请确认手机显示相同号码，再选择共享内容')
    show('accept');show('end');show('route')
   }else if(x.qr){
    if(armed&&armed!==x.invite)return end('自动接听码已过期',false)
    known=x.invite;link=x.link;$('qr').src=x.qr;show('pair');show('route',!armed)
    expires=x.expires;countdown()
    say('endpoint',new URL(link).host+' · 核对证书')
    say('fingerprint',x.fingerprint)
    if(armed){state('自动接听已开启');say('title','请用手机扫码拨号');return}
    state('等待来电');say('title','拨给这台 Mac');say('hint','')
   }
  }else if(x.answer&&!answered){
   routed=x.routed;answered=true;state('正在接通')
   await pc.setRemoteDescription({type:'answer',sdp:x.answer})
   watchConnection()
  }
 }catch(e){
  if(e.message.includes('结束'))end(e.message,false)
  else if(Date.now()-last>10000||e.name==='OperationError')end('连接中断，请检查网络')
 }
 finally{busy=false}
}
if(!auth)end('请用完整邀请链接打开',false)
else{
 if(!host){show('dial');state('准备就绪');say('hint','接通前会请求麦克风权限，默认静音')}
 if(host)checkMic()
 poll();setInterval(poll,850)
}
