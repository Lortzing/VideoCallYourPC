import {chromium} from 'playwright-core'
import {spawn} from 'node:child_process'
import {once} from 'node:events'
import assert from 'node:assert/strict'
const server=spawn(process.execPath,['server.js'],{env:{...process.env,NO_OPEN:'1',LAN_IP:process.env.TEST_IP||'127.0.0.1'},stdio:['ignore','pipe','inherit']})
let browser
try{
 const url=(await once(server.stdout,'data'))[0].toString().match(/http:\/\/\S+/)[0]
 browser=await chromium.launch({channel:'chrome',headless:true,args:['--use-fake-device-for-media-stream','--use-fake-ui-for-media-stream','--autoplay-policy=no-user-gesture-required']})
 const a=await browser.newPage(), b=await browser.newPage({ignoreHTTPSErrors:true,viewport:{width:390,height:844},isMobile:true,hasTouch:true})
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
 await b.goto(link)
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
 await a.click('#copy')
 const fresh=await a.evaluate(()=>window.invite)
 assert.notEqual(fresh,link)
 await b.goto(fresh)
 await b.click('#dial')
 await a.click('#accept')
 await b.waitForFunction(()=>document.querySelector('video').videoWidth>0)
 assert.equal(await b.isVisible('#talk'),false)
 await a.click('#end')
 await b.waitForFunction(()=>window.mic.readyState==='ended')
 console.log('PASS video-only call and Mac hangup')
 await a.waitForSelector('#pair')
 await a.click('#copy')
 await b.goto(await a.evaluate(()=>window.invite))
 await b.click('#dial');await a.click('#accept')
 await b.waitForSelector('#full')
 await b.evaluate(()=>window.simulateState('disconnected'))
 await b.waitForFunction(()=>window.mic.readyState==='ended')
 await a.waitForSelector('#pair')
 console.log('PASS simulated transient disconnect, muted recovery and prolonged disconnect cleanup')
 assert.deepEqual(errors,[])
 console.log('PASS pairing, replay rejection, push-to-talk, mute, hangup and renewal')
}catch(e){
 for(const c of browser?.contexts()||[])for(const p of c.pages())console.log(await p.locator('body').innerText())
 throw e
}finally{await browser?.close();server.kill()}
