import assert from 'node:assert/strict'
import {microphone} from '../microphone.js'
const state={target:'BH',input:'A',available:true,installed:true}
const mic=microphone((from,to)=>{
 if(!from)return JSON.stringify(state)
 assert.equal(state.input,from)
 state.input=to
})
mic.activate()
assert.equal(state.input,'BH')
mic.restore()
assert.equal(state.input,'A')
mic.activate()
state.input='manually-selected'
mic.restore()
assert.equal(state.input,'manually-selected')
state.input='BH'
mic.activate()
mic.restore()
assert.equal(state.input,'BH')
state.input='A'
state.available=false
assert.throws(()=>mic.activate())
assert.equal(state.input,'A')
console.log('PASS restoration, manual input changes, preselected and missing virtual device')
