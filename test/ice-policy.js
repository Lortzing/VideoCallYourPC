import test from 'node:test'
import assert from 'node:assert/strict'
import {assertDirectCandidate,assertDirectSDP,assertDirectPair} from '../direct/ice-policy.js'

// Synthetic samples only: documentation addresses and example names.
const HOST='candidate:1 1 udp 2122260223 192.0.2.10 54321 typ host'
const SRFLX='candidate:2 1 udp 1686052607 203.0.113.7 40000 typ srflx raddr 192.0.2.10 rport 54321'
const PRFLX='candidate:3 1 udp 1845501695 203.0.113.8 40001 typ prflx raddr 192.0.2.10 rport 54321'
const relay=(type='relay')=>`candidate:4 1 udp 41886207 203.0.113.9 3478 typ ${type} raddr 192.0.2.10 rport 54321`

const host=(port='54321')=>`candidate:1 1 udp 2122260223 192.0.2.10 ${port} typ host`
const withField=(index,value)=>{
 const tokens=HOST.slice(10).split(' ')
 tokens[index]=value
 return 'candidate:'+tokens.join(' ')
}
const sdp=(...lines)=>['v=0','o=- 1 2 IN IP4 192.0.2.10','s=-','t=0 0',
 'm=application 9 UDP/DTLS/SCTP webrtc-datachannel','c=IN IP4 0.0.0.0',
 'a=ice-ufrag:AbC1','a=ice-pwd:0123456789abcdef0123456789abcdef',...lines,''].join('\r\n')

function rejects(check,input,code){
 assert.throws(()=>check(input),error=>{
  assert.ok(error instanceof Error)
  assert.equal(error.code,code)
  assert.equal(error.message,'ice-policy: '+code)
  assert.deepEqual(Object.keys(error),['code'])
  if(typeof input==='string'&&input.length>0){
   assert.ok(!error.message.includes(input))
   assert.ok(!String(error.stack).includes(input))
  }
  return true
 })
}

test('accepts host, srflx and prflx candidates',()=>{
 const valid=[
  HOST,
  '1 1 udp 2122260223 192.0.2.10 54321 typ host',
  'candidate:abc+/9 2 udp 1686052607 2001:db8::1 9 typ srflx raddr 2001:db8::2 rport 9',
  'candidate:2 1 tcp 1518280447 192.0.2.20 9 typ host tcptype passive',
  'candidate:3 1 udp 1845501695 203.0.113.7 40000 typ srflx raddr 0.0.0.0 rport 0 generation 0 ufrag AbC1 network-id 1 network-cost 10',
  'candidate:3 1 tcp 1845501695 203.0.113.7 40000 typ srflx raddr 192.0.2.10 rport 0 tcptype so',
  PRFLX,
  'candidate:5 1 udp 2122260223 9f3a1c2e-1111-2222-3333-444455556666.local 54321 typ host',
  'candidate:5 1 udp 2122260223 host.example.test 54321 typ host',
  'candidate:6 256 udp 2147483647 192.0.2.10 65535 typ host ufrag 1234',
  'candidate:6 1 udp 1 ::1 1 typ host',
  'candidate:6 1 udp 1 ::ffff:192.0.2.10 1 typ host',
  'candidate:'+'a'.repeat(32)+' 1 udp 1 192.0.2.10 1 typ host generation 4294967295 ufrag '+'b'.repeat(256),
  'candidate:6 1 udp 1 192.0.2.10 1 typ host ufrag abcd network-id 9999999999999999 network-cost 0'
 ]
 for(const text of valid)assert.equal(assertDirectCandidate(text),true,text)
})

test('rejects relay in any letter case',()=>{
 for(const type of ['relay','RELAY','Relay','rElAy'])rejects(assertDirectCandidate,relay(type),'relay-not-allowed')
})

test('rejects any typ outside host, srflx and prflx',()=>{
 for(const type of ['foo','HOST','Host','srflx2','relayx','host.']){
  rejects(assertDirectCandidate,`candidate:1 1 udp 2122260223 192.0.2.10 54321 typ ${type}`,'type-not-allowed')
 }
})

test('rejects a repeated typ and a relay hidden behind a valid typ',()=>{
 rejects(assertDirectCandidate,HOST+' typ relay','duplicate-attribute')
 rejects(assertDirectCandidate,HOST+' typ host','duplicate-attribute')
 rejects(assertDirectCandidate,HOST+' typ srflx','duplicate-attribute')
 rejects(assertDirectCandidate,HOST+' relay 1','unknown-attribute')
 rejects(assertDirectCandidate,HOST+' raddr relay.example.test rport 1 tcptype relay','invalid-field')
})

test('rejects newline injection and non-printable characters',()=>{
 const breaks=['\n','\r\n','\r','\v','\f',String.fromCharCode(0x85),String.fromCharCode(0x2028),String.fromCharCode(0x2029)]
 for(const brk of breaks){
  rejects(assertDirectCandidate,HOST+brk+'a='+relay(),'line-break')
  rejects(assertDirectCandidate,HOST+brk,'line-break')
  rejects(assertDirectCandidate,brk+HOST,'line-break')
 }
 for(const bad of ['\0','\t',String.fromCharCode(0x7f),String.fromCharCode(0xe9)]){
  rejects(assertDirectCandidate,HOST+bad,'invalid-character')
  rejects(assertDirectCandidate,'candidate:1 1'+bad+'udp 2122260223 192.0.2.10 54321 typ host','invalid-character')
 }
})

test('rejects invalid ports and accepts the 1..65535 range',()=>{
 for(const port of ['1','65535'])assert.equal(assertDirectCandidate(host(port)),true)
 for(const port of ['0','65536','99999','123456','-1','+1','12a','01','1.5','0x10']){
  rejects(assertDirectCandidate,host(port),'invalid-field')
 }
 rejects(assertDirectCandidate,host(String.fromCharCode(0xff15,0xff14,0xff13,0xff12,0xff11)),'invalid-character')
 rejects(assertDirectCandidate,host(''),'invalid-structure')
 for(const port of ['65536','123456','-1','x'])rejects(assertDirectCandidate,'candidate:2 1 udp 1686052607 203.0.113.7 40000 typ srflx raddr 192.0.2.10 rport '+port,'invalid-field')
 assert.equal(assertDirectCandidate('candidate:2 1 udp 1686052607 203.0.113.7 40000 typ srflx raddr 0.0.0.0 rport 0'),true)
})

test('rejects invalid numeric fields',()=>{
 for(const value of ['0','257','1000','01','a','-1','+1','1.0'])rejects(assertDirectCandidate,withField(1,value),'invalid-field')
 for(const value of ['0','2147483648','12345678901','-1','x','1e3'])rejects(assertDirectCandidate,withField(3,value),'invalid-field')
 for(const value of ['a'.repeat(33),'a-b','a:b','a.b'])rejects(assertDirectCandidate,withField(0,value),'invalid-field')
 for(const value of ['UDP','Udp','sctp','SCTP','udp,'])rejects(assertDirectCandidate,withField(2,value),'invalid-field')
 for(const index of [0,1,2,3])rejects(assertDirectCandidate,withField(index,''),'invalid-structure')
 rejects(assertDirectCandidate,HOST+' generation 4294967296','invalid-field')
 rejects(assertDirectCandidate,HOST+' generation x','invalid-field')
 rejects(assertDirectCandidate,HOST+' network-id '+'9'.repeat(17),'invalid-field')
 rejects(assertDirectCandidate,HOST+' network-cost -1','invalid-field')
 for(const value of ['abc','a'.repeat(257),'ab-cd'])rejects(assertDirectCandidate,HOST+' ufrag '+value,'invalid-field')
})

test('rejects malformed addresses',()=>{
 const bad=['192.0.2.999','192.0.2','1.2.3.4.5','192.0.2.01','0x7f.1','2001:db8:::1','fe80::1%en0','::1%lo0',
  'host..test','-bad.test','bad-.test','localhost','host.example.test.','a_b.test','host.1',
  'x'.repeat(64)+'.test','host.example.test:54321','[2001:db8::1]']
 for(const address of bad){
  rejects(assertDirectCandidate,`candidate:1 1 udp 2122260223 ${address} 54321 typ host`,'invalid-field')
  rejects(assertDirectCandidate,`candidate:1 1 udp 2122260223 192.0.2.10 54321 typ srflx raddr ${address} rport 1`,'invalid-field')
 }
})

test('rejects malformed structure and unknown or repeated attributes',()=>{
 const bad=[
  'candidate:',
  ' '+HOST,
  HOST+' ',
  HOST+'  generation 0',
  'candidate:1  1 udp 2122260223 192.0.2.10 54321 typ host',
  'candidate:1 1 udp 2122260223 host .test 54321 typ host',
  HOST+' generation',
  HOST+' generation 0 ufrag',
  'candidate:1 1 udp 2122260223 192.0.2.10 typ host',
  'candidate:1 1 udp 2122260223 192.0.2.10 54321 host',
  'candidate:1 1 udp 2122260223 192.0.2.10 54321 typ',
  'candidate:1 1 udp 2122260223 192.0.2.10 54321 TYP host',
  'candidate:1 1 udp 2122260223 192.0.2.10 54321 generation 0 typ host',
  HOST+' generation 0 ufrag abcd extra'
 ]
 for(const text of bad)rejects(assertDirectCandidate,text,'invalid-structure')
 for(const text of ['candidate:candidate:1 1 udp 2122260223 192.0.2.10 54321 typ host','a='+HOST,'a=candidate:'+HOST]){
  rejects(assertDirectCandidate,text,'invalid-field')
 }
 for(const extra of ['foo bar','__proto__ x','constructor x','toString x','rAddr 192.0.2.1 rport 1','raddr 192.0.2.1 rport 1 relay 1']){
  rejects(assertDirectCandidate,HOST+' '+extra,'unknown-attribute')
 }
 for(const extra of ['generation 0 generation 1','ufrag abcd ufrag efgh','raddr 192.0.2.1 rport 1 raddr 192.0.2.2 rport 2']){
  rejects(assertDirectCandidate,HOST+' '+extra,'duplicate-attribute')
 }
})

test('enforces base and tcptype rules',()=>{
 rejects(assertDirectCandidate,HOST+' raddr 192.0.2.11 rport 1','invalid-field')
 rejects(assertDirectCandidate,HOST+' raddr 192.0.2.11','invalid-field')
 rejects(assertDirectCandidate,HOST+' rport 1','invalid-field')
 rejects(assertDirectCandidate,'candidate:2 1 udp 1686052607 203.0.113.7 40000 typ srflx','invalid-field')
 rejects(assertDirectCandidate,'candidate:2 1 udp 1686052607 203.0.113.7 40000 typ srflx raddr 192.0.2.10','invalid-field')
 rejects(assertDirectCandidate,'candidate:2 1 udp 1686052607 203.0.113.7 40000 typ prflx rport 1','invalid-field')
 rejects(assertDirectCandidate,'candidate:2 1 udp 1686052607 203.0.113.7 40000 typ prflx','invalid-field')
 rejects(assertDirectCandidate,HOST+' tcptype active','invalid-field')
 rejects(assertDirectCandidate,'candidate:2 1 tcp 1518280447 192.0.2.20 9 typ host tcptype ','invalid-structure')
 for(const value of ['act','ACTIVE','relay']){
  rejects(assertDirectCandidate,'candidate:2 1 tcp 1518280447 192.0.2.20 9 typ host tcptype '+value,'invalid-field')
 }
})

test('rejects wrong types, empty input and oversized text',()=>{
 for(const input of [undefined,null,42,true,{},[],Buffer.from(HOST),()=>HOST])rejects(assertDirectCandidate,input,'invalid-input')
 rejects(assertDirectCandidate,'','invalid-input')
 rejects(assertDirectCandidate,'a'.repeat(1025),'too-large')
 rejects(assertDirectCandidate,'a'.repeat(1024),'invalid-structure')
 rejects(assertDirectCandidate,HOST+' '+String.fromCharCode(0xe9).repeat(480),'invalid-character')
 rejects(assertDirectCandidate,HOST+' '+String.fromCharCode(0xe9).repeat(485),'too-large')
})

test('errors are fixed and never carry the input',()=>{
 const marker='MARKER-7f3a9c'
 const samples=[
  `candidate:${marker} 1 udp 2122260223 192.0.2.10 54321 typ relay raddr 192.0.2.10 rport 1`,
  `candidate:1 1 udp 2122260223 ${marker}..test 54321 typ host`,
  `candidate:1 1 udp 2122260223 192.0.2.10 ${marker} typ host`,
  `candidate:1 1 udp 2122260223 192.0.2.10 54321 typ host ${marker} x`
 ]
 const cases=[
  ...samples.map(input=>[assertDirectCandidate,input]),
  [assertDirectCandidate,marker.repeat(300)],
  ...samples.map(input=>[assertDirectSDP,'v=0\r\na='+input+'\r\n']),
  [assertDirectSDP,'a='+marker.repeat(65537)]
 ]
 const messages=new Set()
 const collect=error=>{
  assert.match(error.message,/^ice-policy: [a-z-]+$/)
  assert.match(error.code,/^[a-z-]+$/)
  assert.ok(!error.message.includes(marker))
  assert.ok(!error.code.includes(marker))
  assert.ok(!String(error.stack).includes(marker))
  messages.add(error.message)
  return true
 }
 for(const [check,input] of cases)assert.throws(()=>check(input),collect)
 for(const [local,remote] of [[marker,'host'],['host',marker],['host','relay']])assert.throws(()=>assertDirectPair(local,remote),collect)
 assert.deepEqual([...messages].sort(),['ice-policy: invalid-field','ice-policy: relay-not-allowed','ice-policy: sdp-too-large','ice-policy: too-large','ice-policy: type-not-allowed','ice-policy: unknown-attribute'])
})

test('accepts a trickle initial SDP without candidates',()=>{
 assert.equal(assertDirectSDP(sdp()),true)
 assert.equal(assertDirectSDP(sdp('a=end-of-candidates')),true)
 assert.equal(assertDirectSDP(sdp('a=remote-candidates:1 192.0.2.10 54321 2 2001:db8::1 54322')),true)
})

test('accepts an SDP whose every candidate is direct',()=>{
 assert.equal(assertDirectSDP(sdp('a='+HOST,'a='+SRFLX,'a='+PRFLX)),true)
 assert.equal(assertDirectSDP(sdp('m=audio 9 UDP/TLS/RTP/SAVPF 111','a='+HOST,'m=video 9 UDP/TLS/RTP/SAVPF 96','a='+SRFLX)),true)
 assert.equal(assertDirectSDP(['v=0','a='+HOST,'a='+SRFLX,''].join('\n')),true)
 assert.equal(assertDirectSDP(['v=0','a='+HOST,'a='+SRFLX,''].join('\r')),true)
})

test('rejects a relay candidate anywhere in the SDP',()=>{
 for(const type of ['relay','RELAY','Relay']){
  const line='a='+relay(type)
  rejects(assertDirectSDP,sdp(line),'relay-not-allowed')
  rejects(assertDirectSDP,sdp('a='+HOST,line),'relay-not-allowed')
  rejects(assertDirectSDP,sdp('a='+HOST,'m=video 9 UDP/TLS/RTP/SAVPF 96',line),'relay-not-allowed')
  rejects(assertDirectSDP,'v=0\r\na='+HOST+'\r\n'+line,'relay-not-allowed')
  rejects(assertDirectSDP,'v=0\r\na='+HOST+'\n'+line,'relay-not-allowed')
  rejects(assertDirectSDP,'v=0\r\na='+HOST+'\r'+line,'relay-not-allowed')
  rejects(assertDirectSDP,'v=0\r\na='+HOST+'\r\na='+SRFLX+'\r\n'+line,'relay-not-allowed')
 }
})

test('rejects candidate-like lines a lenient parser could accept',()=>{
 rejects(assertDirectSDP,sdp(HOST),'invalid-structure')
 rejects(assertDirectSDP,sdp(' a='+HOST),'invalid-structure')
 rejects(assertDirectSDP,sdp('a= '+HOST),'invalid-structure')
 rejects(assertDirectSDP,sdp('a = '+HOST),'invalid-structure')
 rejects(assertDirectSDP,sdp('A='+HOST),'invalid-structure')
 rejects(assertDirectSDP,sdp('a=CANDIDATE:1 1 udp 2122260223 192.0.2.10 54321 typ host'),'invalid-structure')
 rejects(assertDirectSDP,sdp('a=candidate :1 1 udp 2122260223 192.0.2.10 54321 typ host'),'invalid-structure')
 rejects(assertDirectSDP,sdp('a=candidate:'),'invalid-structure')
 rejects(assertDirectSDP,sdp('a='+HOST+' '),'invalid-structure')
 rejects(assertDirectSDP,sdp('a='+HOST+' typ relay'),'duplicate-attribute')
 rejects(assertDirectSDP,sdp('a=candidate:'+'x'.repeat(1014)),'invalid-structure')
 rejects(assertDirectSDP,sdp('a=candidate:'+'x'.repeat(1015)),'too-large')
})

test('rejects invalid remote-candidates lines',()=>{
 for(const line of ['a=remote-candidates:','a=remote-candidates:1 192.0.2.10','a=remote-candidates:1 192.0.2.10 0',
  'a=remote-candidates:1 192.0.2.10 65536','a=remote-candidates:1 192.0.2.999 1','a=remote-candidates:0 192.0.2.10 1',
  'a=remote-candidates:1 192.0.2.10 1 2']){
  rejects(assertDirectSDP,sdp(line),'invalid-remote-candidates')
 }
 rejects(assertDirectSDP,sdp('remote-candidates:1 192.0.2.10 1'),'invalid-structure')
 rejects(assertDirectSDP,sdp(' a=remote-candidates:1 192.0.2.10 1'),'invalid-structure')
})

test('rejects SDP input that is not printable ASCII or is oversized',()=>{
 rejects(assertDirectSDP,sdp('a='+HOST+'\0'),'invalid-character')
 rejects(assertDirectSDP,sdp('a='+HOST+String.fromCharCode(0x2028)+'a='+relay()),'invalid-character')
 rejects(assertDirectSDP,sdp('s=caf'+String.fromCharCode(0xe9)),'invalid-character')
 rejects(assertDirectSDP,sdp('a=ice-ufrag:Ab\tC1'),'invalid-character')
 rejects(assertDirectSDP,'a='+'x'.repeat(65537),'sdp-too-large')
 assert.equal(assertDirectSDP('a='+'x'.repeat(65534)),true)
 for(const input of [undefined,null,42,{},[],Buffer.from('v=0')])rejects(assertDirectSDP,input,'invalid-input')
 rejects(assertDirectSDP,'','invalid-input')
})

function rejectsPair(local,remote,code){
 assert.throws(()=>assertDirectPair(local,remote),error=>{
  assert.ok(error instanceof Error)
  assert.equal(error.code,code)
  assert.equal(error.message,'ice-policy: '+code)
  assert.deepEqual(Object.keys(error),['code'])
  const fixed='ice-policy: '+code
  for(const input of [local,remote]){
   // A short type such as "relay" is legitimately part of the fixed code.
   if(typeof input==='string'&&input.length>0&&!fixed.includes(input)){
    assert.ok(!error.message.includes(input))
    assert.ok(!String(error.stack).includes(input))
   }
  }
  return true
 })
}

test('caps the total number of candidates in an SDP at 64',()=>{
 const many=(count,first=1)=>Array.from({length:count},(_,i)=>`a=candidate:${first+i} 1 udp 2122260223 192.0.2.10 ${10000+first+i} typ host`)
 const groups=(count)=>Array.from({length:count},(_,i)=>`${i%2+1} 192.0.2.${i%250+1} ${10000+i}`).join(' ')
 const remote=(count)=>'a=remote-candidates:'+groups(count)
 assert.equal(assertDirectSDP(sdp(...many(64))),true)
 rejects(assertDirectSDP,sdp(...many(65)),'too-many-candidates')
 rejects(assertDirectSDP,sdp(...many(40),'m=video 9 UDP/TLS/RTP/SAVPF 96',...many(25,41)),'too-many-candidates')
 assert.equal(assertDirectSDP(sdp(...many(2),'a='+SRFLX,...many(61,3))),true)
 rejects(assertDirectSDP,sdp(...many(2),'a='+relay(),...many(62,3)),'relay-not-allowed')
 rejects(assertDirectSDP,sdp(...many(64),'a='+relay()),'too-many-candidates')
 rejects(assertDirectSDP,sdp(...many(64),'a='+HOST),'too-many-candidates')
 assert.equal(assertDirectSDP(sdp(...many(63),remote(1))),true)
 rejects(assertDirectSDP,sdp(...many(63),remote(2)),'too-many-candidates')
 rejects(assertDirectSDP,sdp(...many(64),remote(1)),'too-many-candidates')
 assert.equal(assertDirectSDP(sdp(remote(64))),true)
 rejects(assertDirectSDP,sdp(remote(65)),'too-many-candidates')
 assert.equal(assertDirectSDP(sdp(remote(32),remote(32))),true)
 rejects(assertDirectSDP,sdp(remote(33),remote(32)),'too-many-candidates')
 assert.equal(assertDirectSDP(sdp()),true)
})

test('accepts a selected pair whose two types are direct',()=>{
 const types=['host','srflx','prflx']
 for(const local of types)for(const remote of types)assert.equal(assertDirectPair(local,remote),true)
})

test('rejects a selected pair that is missing, relayed or unknown',()=>{
 const sides=[(a,b)=>[a,b],(a,b)=>[b,a]]
 for(const flip of sides){
  for(const type of ['relay','RELAY','Relay','rElAy'])rejectsPair(...flip(type,'host'),'relay-not-allowed')
  for(const type of ['foo','HOST','Host','srflx2','relayx','host ',' host','unknown','host\n'])rejectsPair(...flip(type,'prflx'),'type-not-allowed')
  for(const type of ['',undefined,null,0,1,true,{},[],['host'],Buffer.from('host')])rejectsPair(...flip(type,'srflx'),'missing-pair-type')
 }
 rejectsPair('relay','relay','relay-not-allowed')
 rejectsPair('relay',undefined,'relay-not-allowed')
 rejectsPair(undefined,'relay','missing-pair-type')
 rejectsPair('host','RELAY','relay-not-allowed')
})
