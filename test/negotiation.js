import {test} from 'node:test'
import assert from 'node:assert/strict'
import {negotiation} from '../direct/negotiation.js'
const host='candidate:1 1 udp 100 192.0.2.1 9000 typ host'
const base='v=0\r\n'
const initial=base+'a='+host+'\r\na=remote-candidates:1 192.0.2.2 9001\r\n'
function session(){
 const n=negotiation()
 n.description('mac',initial)
 n.description('phone',base)
 return n
}
test('SDP plus multiple batches share a per-peer limit',()=>{
 const n=session()
 assert.equal(n.trickle('mac',Array(60).fill(host)),62)
 assert.equal(n.trickle('mac',[host,host]),64)
 assert.equal(n.trickle('phone',Array(64).fill(host)),64)
 n.selected('host','srflx')
 assert.equal(n.pairTypesAllowed,true)
 assert.throws(()=>n.trickle('mac',[host]),/too-many-candidates/)
 assert.equal(n.pairTypesAllowed,false)
 assert.throws(()=>n.selected('host','host'),/closed/)
})
test('rejects out-of-order, unknown and duplicate descriptions',()=>{
 assert.throws(()=>negotiation().trickle('phone',[host]),/missing-description/)
 assert.throws(()=>negotiation().selected('host','host'),/incomplete/)
 assert.throws(()=>negotiation().description('other',base),/invalid-side/)
 assert.throws(()=>session().description('mac',base),/duplicate-description/)
})
test('late relay, unknown stats, pair migration and hangup invalidate the path',()=>{
 for(const reject of [n=>n.trickle('phone',[host,host.replace('host','relay')]),
                      n=>n.selected('relay','host'),n=>n.selected('host',undefined)]){
  const n=session()
  assert.equal(n.pairTypesAllowed,false)
  n.selected('prflx','host')
  assert.throws(()=>reject(n),/ice-policy/)
  assert.equal(n.pairTypesAllowed,false)
 }
 const n=session()
 n.selected('host','host')
 n.close()
 assert.equal(n.pairTypesAllowed,false)
 assert.throws(()=>n.trickle('phone',[]),/closed/)
})
