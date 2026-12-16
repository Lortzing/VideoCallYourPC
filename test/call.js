import {loopbackPhone} from './loopback.js'
import {chromium} from 'playwright-core'
import {spawn} from 'node:child_process'
import {once} from 'node:events'
import assert from 'node:assert/strict'
const server=spawn(process.execPath,['server.js'],{env:{...process.env,NO_OPEN:'1',VC_MENU:'',VC_SKYDIVE_TASKS:'',VC_NOTIFY_URL:'',VC_TEST:process.env.TEST_IP?'':'1',LAN_IP:process.env.TEST_IP||'127.0.0.1'},stdio:['ignore','pipe','inherit']})
const done=once(server,"exit")
let browser,proxy
try{
 const url=await Promise.race([once(server.stdout,'data').then(([chunk])=>chunk.toString().match(/http:\/\/\S+/)[0]),done.then(()=>{throw Error('server unavailable')})])
 browser=await chromium.launch({channel:'chrome',headless:true,args:['--use-fake-device-for-media-stream','--use-fake-ui-for-media-stream']})
 const a=await browser.newPage(), b=await browser.newPage({viewport:{width:390,height:844},isMobile:true,hasTouch:true})
 if(!process.env.TEST_IP||process.env.TEST_IP==='127.0.0.1')proxy=await loopbackPhone()
 const phoneURL=proxy?.url||(link=>link)
 const errors=[]
 for(const p of [a,b]){p.on('pageerror',e=>errors.push(e.message));p.setDefaultTimeout(15000)}
 // Fake output only in this test context. Monitor decoded samples without speaker playback.
 await a.addInitScript(()=>{
  navigator.clipboard.writeText=async v=>window.invite=v
  const list=navigator.mediaDevices.enumerateDevices.bind(navigator.mediaDevices)
  navigator.mediaDevices.enumerateDevices=async()=>[...await list(),{deviceId:'test',label:'BlackHole Test',kind:'audiooutput'}]
  HTMLAudioElement.prototype.setSinkId=async function(id){if(id!=='test')throw Error('wrong sink');this.muted=true}
  const play=HTMLAudioElement.prototype.play
  HTMLAudioElement.prototype.play=function(){
   const ctx=new AudioContext(),meter=ctx.createAnalyser(),gain=ctx.createGain()
   gain.gain.value=0
   ctx.createMediaStreamSource(this.srcObject).connect(meter).connect(gain).connect(ctx.destination)
   window.peak=0
   setInterval(()=>{const v=new Float32Array(2048);meter.getFloatTimeDomainData(v);window.peak=Math.max(window.peak,...v)},20)
   return play.call(this)
  }
 })
 await b.addInitScript(()=>{
  const Base=window.RTCPeerConnection
  window.RTCPeerConnection=class extends Base {
   constructor(...args){super(...args);window.connection=this}
   get connectionState(){return window.testState||super.connectionState}
   get localDescription(){
    const d=super.localDescription
    if(!window.lateICE||!d)return d
    return {type:d.type,sdp:d.sdp.replace(/^a=(candidate:.*|end-of-candidates)\r?\n/gm,'')}
   }
   set onicecandidate(handler){
    super.onicecandidate=e=>window.lateICE?setTimeout(()=>handler(e),1400):handler(e)
   }
  }
  window.simulateState=value=>{
   window.testState=value
   window.connection.dispatchEvent(new Event('connectionstatechange'))
  }
  const mic=navigator.mediaDevices.getUserMedia.bind(navigator.mediaDevices)
  navigator.mediaDevices.getUserMedia=async opts=>{
   if(window.deny){window.deny=false;throw new DOMException('Denied','NotAllowedError')}
   const s=await mic(opts);window.mic=s.getAudioTracks()[0];return s
  }
 })
 await a.goto(url)
 await a.waitForFunction(()=>document.querySelector('#fingerprint').textContent.length===95)
 assert.match(await a.textContent('#expiry'),/秒/)
 await a.click('#devices')
 await a.waitForFunction(()=>document.querySelector('#sink').value==='test')
 await a.click('#copy')
 const link=await a.evaluate(()=>window.invite)
 await b.goto(phoneURL(link))
 await b.evaluate(()=>window.deny=true)
 await b.tap('#dial')
 await b.waitForSelector('#dial:has-text("重试拨号")')
 assert.match(await b.textContent('#hint'),/允许麦克风/)
 assert.equal(await a.isVisible('#accept'),false)
 await b.click('#dial')
 await a.waitForSelector('#accept')
 assert.equal(await a.textContent('#pin'),await b.textContent('#pin'))
 assert.equal(await b.evaluate(async token=>(await fetch('/dial',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({auth:token,sdp:'v=0'})})).status,link.split('#')[1]),403)
 await a.click('#accept')
 await b.waitForFunction(()=>document.querySelector('video').videoWidth>0)
 await b.waitForSelector('#talk')
 await b.tap('#full')
 assert.ok(await b.evaluate(()=>document.querySelector('#viewer').scrollWidth>innerWidth))
 await b.setViewportSize({width:844,height:390})
 for(const button of ['#talk','#end','#full']){
  const box=await b.locator(button).boundingBox()
  assert.ok(box.x>=0&&box.y>=0&&box.x+box.width<=844&&box.y+box.height<=390)
 }
 await b.tap('#full')
 await b.setViewportSize({width:390,height:844})
 console.log('PASS permission retry, QR details, mobile zoom and landscape controls')
 assert.equal(await b.evaluate(()=>window.mic.enabled),false)
 assert.ok(await a.evaluate(()=>window.peak<0.001))
 await b.hover('#talk');await b.mouse.down()
 assert.equal(await b.evaluate(()=>window.mic.enabled),true)
 await a.waitForFunction(()=>window.peak>0.01)
 console.log('PASS video width',await b.evaluate(()=>document.querySelector('video').videoWidth),'audio peak',await a.evaluate(()=>window.peak))
 await b.evaluate(()=>window.simulateState('disconnected'))
 assert.equal(await b.isDisabled('#talk'),true)
 assert.equal(await b.evaluate(()=>window.mic.enabled),false)
 await b.evaluate(()=>window.simulateState('connected'))
 assert.equal(await b.isDisabled('#talk'),false)
 assert.equal(await b.evaluate(()=>window.mic.enabled),false)
 await b.mouse.up()
 await b.hover('#talk');await b.mouse.down()
 assert.equal(await b.evaluate(()=>window.mic.enabled),true)
 await b.mouse.up()
 assert.equal(await b.evaluate(()=>window.mic.enabled),false)
 await a.waitForTimeout(1200)
 await a.evaluate(()=>window.peak=0)
 await a.waitForTimeout(800)
 assert.ok(await a.evaluate(()=>window.peak<0.001))
 await b.click('#end')
 assert.equal(await b.evaluate(()=>window.mic.readyState),'ended')
 await a.waitForSelector('#pair')
 assert.match(await a.textContent('#hint'),/手机 · 手动挂断/)
 await a.click('#copy')
 const fresh=await a.evaluate(()=>window.invite)
 assert.notEqual(fresh,link)
 await b.goto(phoneURL(fresh))
 await b.waitForSelector('#dial')
 // A delayed aggregate state notification must not gate an already playable track.
 await b.evaluate(()=>{
  window.testState='connecting'
  window.lateICE=true
  const video=document.querySelector('#screen')
  video.autoplay=false
  const play=video.play.bind(video)
  video.play=()=>window.manualPlay?play():Promise.reject(new DOMException('Blocked','NotAllowedError'))
 })
 await b.click('#dial')
 await a.click('#accept')
 await b.waitForSelector('#resume')
 assert.ok(await b.isVisible('#screen'))
 await b.evaluate(()=>window.manualPlay=true)
 await b.tap('#resume')
 await b.waitForFunction(()=>document.querySelector('#state').textContent.includes('通话中')&&document.querySelector('video').currentTime>0)
 assert.equal(await b.isVisible('#talk'),false)
 await a.click('#diagnostics summary')
 await a.waitForFunction(()=>{
  const data=JSON.parse(document.querySelector('#report').textContent||'null')
  return data?.host.framesSent>0&&data.host.added>0&&data.phone.framesDecoded>0&&data.phone.video==='frame'
 })
 const report=JSON.parse(await a.textContent('#report'))
 assert.ok(report.host.bytesSent>0&&report.phone.bytesReceived>0)
 assert.equal(report.host.pair,'succeeded')
 assert.equal(report.phone.pair,'succeeded')
 assert.match(await a.textContent('#outcome'),/已显示首帧/)
 assert.ok(report.events.some(e=>e.detail==='answer-applied'))
 assert.doesNotMatch(JSON.stringify(report),/candidate:|127\.0\.0\.1|ice-pwd|ice-ufrag/)
 console.log('PASS delayed ICE, manual play, first frame and diagnostics',report.host.framesSent,'sent',report.phone.framesDecoded,'decoded')
 await a.click('#end')
 await b.waitForFunction(()=>window.mic.readyState==='ended')
 console.log('PASS video-only call and Mac hangup')
 await a.waitForSelector('#pair')
 assert.match(await a.textContent('#hint'),/Mac · 手动挂断/)
 await a.click('#copy')
 await b.goto(phoneURL(await a.evaluate(()=>window.invite)))
 await b.click('#dial');await a.click('#accept')
 await b.waitForFunction(()=>document.querySelector('#state').textContent.includes('通话中')&&window.connection.connectionState==='connected')
 await b.evaluate(()=>window.simulateState('disconnected'))
 await b.waitForFunction(()=>window.mic.readyState==='ended')
 await a.waitForSelector('#pair')
 assert.match(await a.textContent('#hint'),/手机 · 断线后未恢复/)
 console.log('PASS simulated transient disconnect, muted recovery and prolonged disconnect cleanup')
 await a.click('#copy')
 await b.goto(phoneURL(await a.evaluate(()=>window.invite)))
 await b.click('#dial')
 await a.waitForSelector('#accept')
 await b.reload()
 await a.waitForSelector('#pair')
 assert.match(await a.textContent('#hint'),/手机 · 页面离开或刷新/)
 await a.click('#diagnostics summary')
 await a.waitForFunction(()=>document.querySelector('#report').textContent.includes('pagehide'))
 console.log('PASS pagehide distinguished from manual hangup after automatic host reload')
 // Model an ICE path with no usable remote candidates, without changing the
 // computer's network. Signaling and the fallback still use real requests.
 await a.click('#copy')
 await b.goto(phoneURL(await a.evaluate(()=>window.invite)))
 await b.waitForSelector('#dial')
 for(const page of [a,b]){
  await page.evaluate(()=>{
   const Base=window.RTCPeerConnection
   window.RTCPeerConnection=class extends Base {
    async addIceCandidate(){}
    async setRemoteDescription({type,sdp}){
     await super.setRemoteDescription({type,sdp:sdp.replace(/^a=(candidate:.*|end-of-candidates)\r?\n/gm,'')})
    }
   }
  })
 }
 await a.evaluate(()=>{
  navigator.mediaDevices.getDisplayMedia=async()=>{
   const canvas=document.createElement('canvas'),g=canvas.getContext('2d')
   canvas.width=800;canvas.height=450
   let n=0
   setInterval(()=>{g.fillStyle=++n%2?'#e00':'#00e';g.fillRect(0,0,800,450)},350)
   const stream=canvas.captureStream(10)
   window.testScreen=stream.getVideoTracks()[0]
   return stream
  }
 })
 const dial=b.waitForResponse(r=>r.url().endsWith('/dial'))
 await b.click('#dial')
 const {id}=await (await dial).json()
 const frameStatus=token=>b.evaluate(async auth=>(await fetch('/frame',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id:auth,auth})})).status,token)
 assert.equal(await frameStatus(id),403)
 await a.click('#accept')
 await b.waitForSelector('#preview')
 await b.waitForFunction(()=>{
  const surface=document.querySelector('#preview')
  const pixel=surface.getContext('2d').getImageData(100,100,1,1).data
  if(pixel[0]>180)window.sawRed=true
  if(pixel[2]>180)window.sawBlue=true
  return window.sawRed&&window.sawBlue
 })
 assert.equal(await frameStatus('invalid'),403)
 assert.equal(await b.isVisible('#talk'),false)
 assert.equal(await b.isVisible('#screen'),false)
 assert.equal(await b.evaluate(()=>window.mic.readyState),'ended')
 await b.tap('#full')
 assert.ok(await b.evaluate(()=>document.querySelector('#viewer').scrollWidth>innerWidth))
 await a.waitForFunction(()=>{
  const data=JSON.parse(document.querySelector('#report').textContent||'null')
  return data?.host.previewSent>1&&data.phone.previewDisplayed>1
 })
 const fallback=JSON.parse(await a.textContent('#report'))
 assert.equal(fallback.host.framesSent,0)
 assert.ok(fallback.events.some(e=>e.detail==='https-preview'))
 assert.doesNotMatch(JSON.stringify(fallback),/data:image|candidate:|127\.0\.0\.1/)
 await b.click('#end')
 assert.equal(await frameStatus(id),403)
 await a.waitForFunction(()=>window.testScreen.readyState==='ended')
 console.log('PASS no ICE path, changing fallback pixels, zoom, mic off, session isolation and cleanup')
 assert.deepEqual(errors,[])
 console.log('PASS pairing, replay rejection, push-to-talk, mute, hangup and renewal')
}catch(e){
 for(const c of browser?.contexts()||[])for(const p of c.pages())console.log(await p.locator('#state,#title,#report').allTextContents())
 throw e
}finally{
 try{await browser?.close()}finally{proxy?.close();server.kill();await done}
}
