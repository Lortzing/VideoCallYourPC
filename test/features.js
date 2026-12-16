import assert from 'node:assert/strict'
import {spawn} from 'node:child_process'
import {once} from 'node:events'
import {rmSync} from 'node:fs'
import {chromium} from 'playwright-core'
import {loopbackPhone} from './loopback.js'

const server=spawn(process.execPath,['server.js'],{env:{PATH:process.env.PATH,HOME:process.env.HOME,NO_OPEN:'1',VC_TEST:'1',LAN_IP:'127.0.0.1'},stdio:['ignore','pipe','inherit']})
const done=once(server,'exit')
let browser,proxy,a,b
try{
 const url=await Promise.race([once(server.stdout,'data').then(([chunk])=>chunk.toString().match(/http:\/\/\S+/)[0]),done.then(()=>{throw Error('server unavailable')})])
 proxy=await loopbackPhone()
 browser=await chromium.launch({channel:'chrome',headless:true,args:['--use-fake-device-for-media-stream','--use-fake-ui-for-media-stream']})
 a=await (await browser.newContext()).newPage()
 b=await browser.newPage({viewport:{width:390,height:844},isMobile:true,hasTouch:true})
 const errors=[]
 for(const p of [a,b]){
  p.setDefaultTimeout(13000)
  p.on('pageerror',e=>errors.push(e.message))
 }
 await a.addInitScript(()=>{
  navigator.clipboard.writeText=async v=>window.invite=v
  const list=navigator.mediaDevices.enumerateDevices.bind(navigator.mediaDevices)
  navigator.mediaDevices.enumerateDevices=async()=>[...await list(),{deviceId:'test-voice',label:'BlackHole Test',kind:'audiooutput'}]
  HTMLAudioElement.prototype.setSinkId=async function(id){
   if(id!=='test-voice')throw Error('wrong sink')
   this.volume=0
  }
  navigator.mediaDevices.getDisplayMedia=async({audio})=>{
   const c=document.createElement('canvas'),g=c.getContext('2d')
   setInterval(()=>{g.fillStyle='green';g.fillRect(0,0,300,150)},100)
   const s=c.captureStream(12)
   if(audio){
    const ctx=new AudioContext(),o=ctx.createOscillator(),dest=ctx.createMediaStreamDestination()
    o.connect(dest);o.start()
    s.addTrack(dest.stream.getAudioTracks()[0])
   }
   window.capture=s;return s
  }
 })
 await b.addInitScript(()=>{
  window.spoken=[];window.tones=0
  speechSynthesis.speak=u=>window.spoken.push(u.text)
  const osc=AudioContext.prototype.createOscillator
  AudioContext.prototype.createOscillator=function(){window.tones++;return osc.call(this)}
  const play=HTMLAudioElement.prototype.play
  HTMLAudioElement.prototype.play=function(){window.remote=this;this.volume=0;return play.call(this)}
 })
 await a.goto(url)
 await a.waitForSelector('#qr')
 await a.click('#copy')
 await b.goto(proxy.url(await a.evaluate(()=>window.invite)))
 await b.check('#remember');await b.click('#dial')
 await a.check('#approve');await a.fill('#label','主手机')
 await a.check('#returnAudio');await a.click('#accept')
 await b.waitForFunction(()=>document.querySelector('video').videoWidth>0&&window.remote?.currentTime>0)
 await a.click('#diagnostics summary')
 await a.waitForFunction(()=>{
  const r=JSON.parse(document.querySelector('#report').textContent||'null')
  return r?.host.audioPacketsSent>0&&r.phone.audioPacketsReceived>0&&r.phone.playback==='playing'
 })
 assert.match(await a.textContent('#hint'),/正在回传/)
 await a.click('#orb')
 await a.click('#ring');await b.waitForFunction(()=>window.tones===2)
 assert.deepEqual(await b.evaluate(()=>spoken),[])
 await a.click('#voiceTab')
 await a.fill('#words','这是一条语音回复');await a.click('#speak')
 await b.waitForFunction(()=>window.spoken.length===1)
 assert.equal(await b.evaluate(()=>tones),2)
 assert.deepEqual(await b.evaluate(()=>spoken),['这是一条语音回复'])
 await a.waitForSelector('#delivery:has-text("手机已收到")')
 await a.click('#fold')
 assert.doesNotMatch(await a.textContent('#report'),/这是一条|主手机/)
 const other=await a.context().newPage()
 await other.goto(url);await other.waitForSelector('#title:has-text("其他标签页")');await other.close()
 assert.equal(await a.evaluate(()=>window.capture.active),true)
 console.log('PASS opt-in audio return, distinct ring and voice, receipt, duplicate console protection')
 await b.reload()
 await b.waitForSelector('#dial:has-text("呼叫我的 Mac")')
 await a.waitForSelector('#pair')
 await a.click('#trusted summary')
 await a.waitForSelector('#targets button')
 await a.click('#targets button')
 await a.waitForSelector('#state:has-text("可信设备自动接听已开启")')
 const stranger=await browser.newPage()
 await stranger.goto(b.url())
 const status=await stranger.evaluate(async()=>{const r=await fetch('/dial',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({sdp:'v=0',redial:true})});return r.status})
 assert.equal(status,403)
 await stranger.close()
 await b.click('#dial')
 await b.waitForFunction(()=>document.querySelector('video').videoWidth>0)
 assert.equal(await a.isVisible('#accept'),false)
 assert.equal(await a.evaluate(()=>window.capture.getAudioTracks().length),0)
 await b.click('#end')
 await a.waitForFunction(()=>window.capture?.active===false)
 await a.waitForSelector('#pair')
 console.log('PASS remembered phone, reload, designated one-call window, stranger rejection and capture cleanup')
 await a.click('#trusted summary')
 await a.click('#deviceList button:has-text("发送提醒")')
 await b.waitForSelector('#inbox:has-text("请求你查看进展")')
 await a.click('#tasks summary')
 await a.fill('[name=prompt]','只用于本机回归')
 a.once('dialog',d=>d.accept())
 await a.click('#createSubmit')
 await a.waitForSelector('#taskList:has-text("已暂停")')
 a.on('dialog',d=>d.accept())
 await a.click('#deviceList button:text-is("自动接听 · 主屏 + Skydive")')
 await a.waitForSelector('#deviceList button:has-text("关闭自动接听")')
 async function directCall(voice=false){
  await b.reload()
  const dial=b.waitForResponse(r=>r.url().endsWith('/dial'))
  await b.click('#dial')
  const {id}=await (await dial).json()
  const access=await b.evaluate(async auth=>(await fetch('/display',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id:auth,auth})})).status,id)
  assert.equal(access,403)
  await b.waitForFunction(()=>{
   const v=document.querySelector('video')
   if(v.videoWidth!==320)return false
   const c=document.createElement('canvas'),ctx=c.getContext('2d')
   ctx.drawImage(v,0,0)
   const pixel=ctx.getImageData(10,10,1,1).data
   if(pixel[0]>180)window.red=true
   if(pixel[2]>180)window.blue=true
   return window.red&&window.blue
  })
  assert.equal(await a.isVisible('#accept'),false)
  assert.equal(await a.evaluate(()=>!!window.capture),false)
  await a.waitForSelector(voice?'#autoState:has-text("正在监听")':'#autoState:has-text("已请求打开")')
  if(voice)await b.waitForSelector('#talk')
  else assert.equal(await b.isVisible('#talk'),false)
  await a.click('#diagnostics summary')
  await a.waitForFunction(()=>document.querySelector('#report').textContent.includes('skydive-'))
  const r=JSON.parse(await a.textContent('#report'))
  const first=r.events.findIndex(e=>e.detail==='video=frame')
  assert.ok(first>=0&&first<r.events.findIndex(e=>e.detail.startsWith('skydive-')))
  assert.equal(r.events.filter(e=>e.detail.startsWith('skydive-')).length,1)
  assert.doesNotMatch(JSON.stringify(r),/test-voice|主手机|image\/jpeg/)
 }
 await directCall()
 await b.click('#end')
 await a.waitForSelector('#pair')
 await directCall()
 await b.click('#end')
 await a.waitForSelector('#pair')
 await a.click('#trusted summary')
 await a.click('#deviceList button:has-text("关闭自动接听")')
 await a.click('#devices')
 await a.waitForFunction(()=>document.querySelector('#sink').value==='test-voice')
 await a.click('#deviceList button:has-text("Skydive 语音")')
 await a.waitForSelector('#deviceList button:has-text("关闭自动接听")')
 await directCall(true)
 if(!await a.isVisible('#deviceList'))await a.click('#trusted summary')
 await a.click('#deviceList button:has-text("撤销信任")')
 await b.waitForFunction(()=>window.remote==null&&document.querySelector('#state').textContent.includes('断开'))
 await a.waitForSelector('#pair')
 await a.click('#trusted summary')
 console.log('PASS repeated persistent auto-answer, Swift test frames, host-only source, simulated Skydive after first frame, in-call revoke')
 await a.waitForSelector('#deviceCount:has-text("0 台")')
 await b.reload()
 await b.waitForSelector('#title:has-text("请扫描")')
 assert.equal(await b.isVisible('#dial'),false)
 assert.deepEqual(errors,[])
 console.log('PASS post-call inbox, saving a paused period task and device revocation')
}catch(e){
 for(const p of [a,b])if(p&&!p.isClosed())console.log(await p.locator('#state,#title,#info,#hint,#deskStatus,#delivery').allTextContents())
 throw e
}finally{
 try{await browser?.close()}finally{proxy?.close();server.kill();await done;rmSync('.local/test-'+server.pid+'.json',{force:true})}
}
