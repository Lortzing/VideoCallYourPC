import {test} from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {runInNewContext} from 'node:vm'

test('Edge comparison keeps the old Web default separate from explicit candidates', () => {
 const html=readFileSync(new URL('../diagnostics/edge-voice.html',import.meta.url),'utf8')
 const script=html.match(/<script>([\s\S]*?)<\/script>/)[1]
 const ui=Object.fromEntries([...html.matchAll(/id="(\w+)"/g)].map(([,name])=>[name,{}]))
 ui.sample.textContent=html.match(/id="sample">([^<]+)/)[1]
 const choices=[],played=[]
 ui.voices.replaceChildren=()=>choices.splice(0)
 ui.voices.append=item=>choices.push(item)
 const voices=[]
 const synth={getVoices:()=>voices,speak:u=>played.push(u),cancel(){}}
 runInNewContext(script,{
  window:{speechSynthesis:synth,addEventListener(){}},
  document:{getElementById:id=>ui[id],createElement:()=>({})},
  SpeechSynthesisUtterance:class {constructor(text){this.text=text}}
 })
 assert.equal(ui.play.disabled,true)
 assert.equal(ui.options.hidden,true)
 assert.match(ui.details.textContent,/无需选择/)
 ui.original.onclick()
 const first=played[0]
 assert.deepEqual(Object.keys(first).sort(),['lang','onend','onerror','onstart','text'])
 assert.equal(first.lang,'zh-CN')
 assert.equal(first.text,ui.sample.textContent)
 voices.push({lang:'en-US'},{lang:'zh-CN',voiceURI:'demo',name:'Demo',localService:true})
 synth.onvoiceschanged()
 assert.equal(choices.length,1)
 assert.equal(ui.options.hidden,false)
 ui.expand.onclick()
 assert.equal(choices.length,2)
 ui.expand.onclick()
 ui.voices.selectedIndex=0
 ui.play.onclick()
 assert.equal(played[1].voice,voices[1])
 first.onerror()
 assert.ok(!ui.status.textContent.includes('失败'))
 ui.stop.onclick()
 played[1].onend()
 assert.equal(ui.status.textContent,'已停止')
 ui.original.onclick()
 assert.equal('voice' in played[2],false)
 synth.getVoices=()=>{throw Error('unavailable')}
 ui.refresh.onclick()
 assert.equal(ui.options.hidden,true)
 ui.original.onclick()
 assert.equal(played[3].lang,'zh-CN')
 const android=readFileSync(new URL('../android/src/CallAudio.java',import.meta.url),'utf8')
 assert.equal(android.match(/static final String SAMPLE = "([^"]+)"/)[1],ui.sample.textContent)
})
