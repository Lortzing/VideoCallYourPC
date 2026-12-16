import {readFileSync} from 'node:fs'
import {createInterface} from 'node:readline/promises'
const cli=createInterface({input:process.stdin,output:process.stdout})
import {chromium} from 'playwright-core'
import {spawn,execFileSync} from 'node:child_process'
import {once} from 'node:events'
import assert from 'node:assert/strict'
const server=spawn(process.execPath,['server.js'],{env:{...process.env,NO_OPEN:'1',LAN_IP:'127.0.0.1'},stdio:['ignore','pipe','inherit']})
const done=once(server,'exit')
const read=()=>JSON.parse(execFileSync('.local/microphone'))
let browser,initial
try{
 const url=await Promise.race([once(server.stdout,'data').then(([chunk])=>chunk.toString().match(/http:\/\/\S+/)[0]),done.then(()=>{throw Error('server unavailable')})])
 initial=read()
 assert.ok(initial.available)
 browser=await chromium.launch({channel:'chrome',ignoreDefaultArgs:['--mute-audio'],args:['--autoplay-policy=no-user-gesture-required']})
 const a=await browser.newPage({permissions:['microphone']})
 const b=await browser.newPage({ignoreHTTPSErrors:true})
 a.setDefaultTimeout(10000);b.setDefaultTimeout(10000)
 await a.addInitScript(()=>{
  navigator.clipboard.writeText=async v=>window.invite=v
  navigator.mediaDevices.getDisplayMedia=async()=>{
   const c=document.createElement('canvas'),g=c.getContext('2d')
   setInterval(()=>{g.fillStyle='blue';g.fillRect(0,0,300,150)},80)
   return c.captureStream(12)
  }
 })
 await b.addInitScript(()=>{
  navigator.mediaDevices.getUserMedia=async()=>{
   const c=new AudioContext(),dest=c.createMediaStreamDestination()
   window.speak=async base64=>{
    const src=c.createBufferSource()
    src.buffer=await c.decodeAudioData(Uint8Array.from(atob(base64),x=>x.charCodeAt(0)).buffer)
    src.connect(dest)
    await c.resume()
    await new Promise(resolve=>{src.onended=()=>resolve();src.start()})
   }
   return dest.stream
  }
 })
 await a.goto(url)
 await a.evaluate(async()=>{
  const [d]=(await navigator.mediaDevices.enumerateDevices()).filter(d=>d.kind==='audioinput'&&/^BlackHole 2ch/.test(d.label))
  if(!d)throw Error('BlackHole input missing')
  const stream=await navigator.mediaDevices.getUserMedia({audio:{deviceId:{exact:d.deviceId},echoCancellation:false,autoGainControl:false,noiseSuppression:false}})
  const c=new AudioContext({sampleRate:48000}),an=c.createAnalyser()
  window.monitor=c.createMediaStreamSource(stream)
  window.monitor.connect(an)
  const data=new Float32Array(an.frequencyBinCount)
  window.db=-150
  setInterval(()=>{an.getFloatFrequencyData(data);window.db=Math.max(window.db,...data)},30)
 })
 const auto=process.argv.includes('--auto')
 if(auto){
  await a.click('#arm')
  await a.waitForFunction(()=>document.querySelector('#state').textContent.includes('自动接听已开启'))
 }else{
  await a.click('#devices')
  await a.check('#automatic')
 }
 await a.click('#copy')
 await b.goto(await a.evaluate(()=>window.invite))
 await b.click('#dial');if(!auto)await a.click('#accept')
 await b.waitForSelector('#talk')
 assert.equal(read().input,initial.target)
 while(await cli.question('Ready. Enter to send .local/command.wav, q to hang up: ')!=='q'){
  assert.equal(read().input,initial.target)
  await b.hover('#talk');await b.mouse.down()
  await a.evaluate(()=>window.db=-150)
  await b.waitForTimeout(500)
  await b.evaluate(data=>window.speak(data),readFileSync('.local/command.wav').toString('base64'))
  await b.waitForTimeout(900)
  await b.mouse.up()
  console.log('BlackHole peak dB',await a.evaluate(()=>window.db))
 }
 await b.click('#end')
 await a.waitForSelector('#pair')
 if(auto)assert.match(execFileSync('osascript',['-e','tell application "System Events" to tell process "Skydive" to get name of menu items of menu 1 of menu bar item "Session" of menu bar 1'],{encoding:'utf8'}),/Start Voice/)
 assert.equal(read().input,initial.input)
 console.log('PASS input restoration')
}catch(e){
 for(const c of browser?.contexts()||[])for(const p of c.pages())console.log(await p.locator('body').innerText())
 throw e
}finally{
 cli.close();await browser?.close();server.kill();await done
 if(initial)assert.equal(read().input,initial.input)
}
