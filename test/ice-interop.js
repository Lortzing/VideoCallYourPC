// Compare exactly the same synthetic inputs across all three parsers.
import {spawnSync} from 'node:child_process'
import {assertDirectCandidate,assertDirectSDP,assertDirectPair} from '../direct/ice-policy.js'

const cases=[]
function add(kind,...args){
 let expected='ok'
 try{
  if(kind==='sdp')assertDirectSDP(args[0])
  else{
   for(const candidate of args)assertDirectCandidate(candidate)
   if(kind==='pair')assertDirectPair(...args.map(text=>text.split(' ')[7]))
  }
 }catch{expected='reject'}
 const line=[kind,...args.map(x=>Buffer.from(x).toString('base64'))].join(' ')
 cases.push({kind,line,expected})
}
const host='candidate:1 1 udp 2122260223 192.0.2.1 50000 typ host'
const base=' raddr 0.0.0.0 rport 0'
const candidates=[host,host.replace('udp','tcp')+' tcptype passive',host.slice(10)]
for(const type of ['host','srflx','prflx','relay','Relay','RELAY','unknown']){
 for(const extra of ['',base,' raddr 0.0.0.0',' rport 0',' typ relay',' generation 0 ufrag AbC1 network-id 2 network-cost 10']){
  candidates.push(host.replace('host',type)+extra)
 }
}
for(const addr of ['::1','2001:db8::1','2001:db8::192.0.2.1','fe80::1%en0','1::2::3','::',
 '255.255.255.255','192.000.2.1','256.1.2.3','abc.local','name.123','localhost','a..test',
 'a'.repeat(64)+'.test','-bad.test','例.test','[::1]']){
 candidates.push(host.replace('192.0.2.1',addr))
}
for(const value of ['0','01','256','257','65535','65536','2147483647','2147483648','-1','1.0','1e5']){
 for(const index of [1,3,5]){
  const tokens=host.split(' ')
  tokens[index]=value
  candidates.push(tokens.join(' '))
 }
}
for(const sep of ['  ','\t','\n','\r','\0','\u2028'])candidates.push(host.replace(' typ',sep+'typ'))
for(const value of candidates){
 add('candidate',value)
 add('sdp','v=0\r\na='+value+'\r\n')
 add('pair',host,value)
 add('pair',value,host)
}
for(const n of [1,63,64,65]){
 add('sdp',('a='+host+'\r\n').repeat(n))
 add('sdp','a=remote-candidates:'+Array(n).fill('1 192.0.2.1 50000').join(' '))
}
for(const prefix of ['a=',' a=','A=','a = ',''])add('sdp',prefix+host.replace('host','relay'))
const input=cases.map(x=>x.line+'\n').join('')
for(const [tool,args] of [['.local/ice-cross/apple',['--pipe']],
 ['java',['-Djdk.net.hosts.file=/dev/null','-cp','.local/ice-cross/classes','com.lortzing.videocall.DirectICECheck','--pipe']]]){
 const run=spawnSync(tool,args,{input,encoding:'utf8',timeout:30000})
 if(run.error||run.status!==0)throw Error(tool+' check failed')
 const results=run.stdout.trimEnd().split(/\r?\n/)
 if(results.length!==cases.length)throw Error(tool+' result count '+results.length)
 const failed=cases.flatMap(({expected,kind},i)=>results[i]===expected?[]:[kind+' #'+i+' expected '+expected])
 if(failed.length)throw Error(tool+' '+failed.length+' mismatches: '+failed.slice(0,12).join(', '))
 console.log(tool+' matched '+cases.length+' ICE cases')
}
