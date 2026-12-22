import test from 'node:test'
import assert from 'node:assert/strict'
import {mkdtempSync,mkdirSync,writeFileSync,rmSync,chmodSync,readFileSync,statSync} from 'node:fs'
import {DatabaseSync} from 'node:sqlite'
import {exportSettings} from '../rtc/task-settings.js'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {nativeScheduler} from '../native-tasks.js'

test('invalid UTF-8, lone surrogates and escaped history overflow are rejected before committing',async t=>{
 const root=mkdtempSync(join(tmpdir(),'task-ipc-'))
 t.after(()=>rmSync(root,{recursive:true,force:true}))
 mkdirSync(join(root,'.local'))
 const path=join(root,'.local','desk.json')
 const a=rig(),request={op:'import',admin:true,confirmed:true,path}
 const item={...create,name:'a',id:'t',submitted:0}
 for(const patch of [{prompt:'\uD800'},{name:'\uDC00'},{last:'\uD800'},{history:[{text:'\uD800',at:1}]}]){
  writeFileSync(path,JSON.stringify({tasks:[{...item,...patch}]}))
  assert.ok((await a.call(request)).error)
 }
 const history=Array(12).fill({text:'\u0001'.repeat(2000),at:1})
 writeFileSync(path,JSON.stringify({tasks:Array.from({length:30},(_,i)=>({...item,id:String(i),history}))}))
 assert.ok((await a.call(request)).error)
 const invalid=Buffer.from(JSON.stringify({tasks:[{...item,prompt:'x'}]}))
 invalid[invalid.lastIndexOf(120)]=255
 writeFileSync(path,invalid)
 assert.ok((await a.call(request)).error)
 assert.equal(a.writes,0)
 assert.equal(a.state().tasks.length,0)
})

test('private v1 settings restore is opt-in and paused, with no authority, targets or uncertain work',async t=>{
 const dir=mkdtempSync(join(tmpdir(),'vcpc-settings-'))
 t.after(()=>rmSync(dir,{recursive:true,force:true}))
 const path=join(dir,'tasks-v1.sqlite')
 const output=join(dir,'task-settings-v1.json')
 const r=rig()
 await r.call(enable)
 await r.call(create)
 const base=r.saved.tasks[0]
 const exclude=[{revoked:true},{closed:true},{sending:true},{pending:{}},{submitted:1},
  {target:phone},{imported:true},{history:[{}]},{schedule:'timed',minutes:undefined,at:'2001-01-01T12:00'}]
 const db=new DatabaseSync(path)
 try {
  db.exec('CREATE TABLE state(id INTEGER PRIMARY KEY, value TEXT)')
  db.prepare('INSERT INTO state VALUES (1,?)').run(JSON.stringify({version:1,inbox:[{text:'secret'}],
   tasks:[base,...exclude.map((patch,i)=>({...base,id:'skip'+i,...patch}))]}))
 } finally { db.close() }
 chmodSync(path,0o600)
 assert.deepEqual(exportSettings(dir,dir),{saved:1,skipped:exclude.length})
 assert.throws(()=>exportSettings(dir,dir))
 assert.equal(statSync(output).mode&0o777,0o600)
 const bytes=readFileSync(output,'utf8')
 const saved=JSON.parse(bytes)
 assert.deepEqual(Object.keys(saved.tasks[0]).sort(),['id','limit','minutes','mode','name','prompt','schedule','submitted'])
 assert.ok(!bytes.includes('secret'))
 const restore={op:'import',admin:true,path:output,confirmed:true}
 assert.ok((await r.call(restore)).error)
 const target=rig()
 assert.ok((await target.call({...restore,admin:false})).error)
 assert.ok((await target.call(restore)).state)
 const task=target.saved.tasks[0]
 assert.equal(task.enabled,false)
 assert.equal(task.target,null)
 assert.equal(task.next,null)
 assert.equal(task.prompt,base.prompt)
 await target.call(enable)
 target.time+=600000
 await target.call(tick)
 assert.deepEqual(target.sent,[])
 saved.tasks[0].enabled=true
 writeFileSync(output,JSON.stringify(saved))
 assert.ok((await rig().call(restore)).error)
 delete saved.tasks[0].enabled
 saved.version=2
 writeFileSync(output,JSON.stringify(saved))
 assert.ok((await rig().call(restore)).error)
})

const create={op:'change',action:'create',prompt:'  test\nabc  ',confirmed:true,
              schedule:'period',minutes:2,limit:1,activate:true,mode:'skydive'}
const enable={op:'gate',enabled:true,admin:true}
const tick={op:'tick',allow:true}
const phone='test-1'
const other='test-2'

function rig(input) {
 const o={time:Date.now(),saved:{version:1,tasks:[],inbox:[]},sent:[],fail:false,writes:0}
 o.reload=()=>{
  const service=nativeScheduler({input,store:{data:structuredClone(o.saved),save(db){
   if (o.fail) throw Object.assign(Error('test'),{fatal:true})
   o.writes++
   o.saved=structuredClone(db)
  }},now:()=>o.time,dispatch:async text=>{
   o.sent.push(text)
   assert.ok(o.saved.tasks.some(t=>t.sending || t.pending))
   if (o.lost) throw Object.assign(Error('private'),{stage:o.failureStage||'returnUnknown'})
   if (o.failReceipt) o.fail=true
   return 'button'
  },probe:async()=>'safe',snapshot:async cwd=>{assert.ok(cwd);return {text:'git',key:'fresh'}}})
  o.call=service.request
  o.state=service.state
 }
 o.reload()
 return o
}
test('permission split, disabled creation, activation confirmation and interlock',async()=>{
 const r=rig()
 assert.ok((await r.call({...enable,admin:false})).error)
 assert.ok((await r.call({op:'inspect'})).error)
 assert.equal((await r.call({op:'inspect',admin:true})).message,'safe')
 assert.ok((await r.call(create)).error)
 assert.ok((await r.call({...create,schedule:'once'})).error)
 assert.ok((await r.call({...create,activate:false})).state)
 assert.equal((await r.call({op:'preview',schedule:'period',minutes:2})).preview,r.time+120000)
 await r.call(enable)
 const resume={op:'change',action:'resume',taskId:r.saved.tasks[0].id}
 assert.ok((await r.call(resume)).error)
 assert.ok((await r.call({...resume,confirmed:true})).state)
 assert.ok((await r.call(create)).error)
 r.time+=120000
 await r.call({...tick,allow:false})
 assert.equal(r.sent.length,0)
 await r.call(tick)
 assert.deepEqual(r.sent,[create.prompt])
 assert.equal(r.saved.tasks[0].closed,true)
 assert.equal(r.saved.tasks[0].name,'')
 assert.equal(r.saved.inbox.length,0)
 r.reload()
 assert.equal(r.state().enabled,false)
})
test('successful receipt stays scoped, durable and distinct from delivery',async()=>{
 const r=rig()
 await r.call(enable)
 assert.ok((await r.call({...create,target:phone})).error)
 await r.call({op:'sync',ids:[phone,other]})
 await r.call({...create,target:phone,name:'name',limit:3})
 r.time+=120000
 await r.call(tick)
 const [item]=r.saved.inbox
 assert.ok(item && item.recipient===phone && !item.text.includes(create.prompt))
 assert.match(item.text,/执行结果未确认/)
 r.reload()
 await r.call({op:'sync',ids:[phone,other]})
 await r.call({op:'delivered',id:item.id,recipient:other})
 assert.equal(r.saved.inbox.length,1)
 r.time+=30000
 await r.call({op:'delivered',id:item.id,recipient:phone})
 assert.equal(r.saved.inbox.length,0)
 assert.equal(r.saved.tasks[0].delivered,r.time)
 assert.notEqual(r.time,item.at)
 r.time+=120000
 await r.call(tick)
 assert.equal(r.sent.length,1)
 await r.call(enable)
 await r.call(tick)
 assert.equal(r.saved.inbox.length,1)
 assert.equal(r.saved.tasks[0].delivered,null)
 await r.call({op:'sync',ids:[other]})
 assert.equal(r.saved.tasks[0].revoked,true)
 assert.equal(r.saved.tasks[0].enabled,false)
 assert.equal(r.saved.inbox.length,0)
 await r.call({op:'sync',ids:[phone,other]})
 assert.ok((await r.call({op:'change',action:'resume',confirmed:true,taskId:r.saved.tasks[0].id})).error)
})
test('out-of-order delivery acknowledgments only mark the latest round',async()=>{
 const r=rig()
 await r.call({op:'sync',ids:[phone]})
 await r.call(enable)
 await r.call({...create,target:phone,limit:3})
 for(let i=0;i<3;i++){r.time+=120000;await r.call(tick)}
 const [first,second,third]=r.saved.inbox
 r.reload()
 await r.call({op:'sync',ids:[phone]})
 const ack=id=>r.call({op:'delivered',id,recipient:phone})
 r.time+=100
 await ack(second.id)
 assert.equal(r.saved.tasks[0].delivered,null)
 await ack(third.id)
 const delivered=r.time
 assert.equal(r.saved.tasks[0].delivered,delivered)
 r.time+=100
 await ack(first.id)
 assert.equal(r.saved.tasks[0].delivered,delivered)
 assert.equal(r.saved.inbox.length,0)
})
test('unreadable trust temporarily suppresses delivery and targeted ticks without revocation',async()=>{
 const r=rig()
 await r.call({op:'sync',ids:[phone]})
 await r.call(enable)
 await r.call({...create,target:phone,limit:2})
 r.time+=120000
 await r.call(tick)
 const [first]=r.saved.inbox
 await r.call({op:'suspend'})
 await r.call({op:'delivered',id:first.id,recipient:phone})
 r.time+=120000
 await r.call(tick)
 assert.equal(r.sent.length,1)
 assert.equal(r.saved.inbox.length,1)
 assert.ok(r.saved.tasks[0].enabled && !r.saved.tasks[0].revoked)
 await r.call({op:'sync',ids:[phone]})
 await r.call(tick)
 assert.equal(r.sent.length,2)
 assert.equal(r.saved.inbox.length,2)
})
test('before-write failures cannot submit, after-write failures never replay',async()=>{
 const r=rig()
 await r.call(enable)
 await r.call(create)
 r.time+=120000
 r.fail=true
 await assert.rejects(r.call(tick))
 assert.equal(r.sent.length,0)
 r.fail=false
 r.failReceipt=true
 await assert.rejects(r.call(tick))
 assert.equal(r.sent.length,1)
 assert.ok(r.saved.tasks[0].sending)
 r.fail=false
 r.reload()
 await r.call(enable)
 await r.call(tick)
 assert.equal(r.sent.length,1)
 assert.equal(r.saved.tasks[0].closed,true)
 assert.match(r.saved.tasks[0].status,/不明/)
})
test('timed and cron validation and stale restoration',async()=>{
 const r=rig()
 assert.ok((await r.call({...create,schedule:'cron',minutes:undefined,cron:'* * * * * unknown'})).error)
 const local=new Date(r.time+120000)
 const at=new Date(+local-local.getTimezoneOffset()*60000).toISOString().slice(0,16)
 const once={...create,schedule:'timed',minutes:undefined,at,activate:false}
 assert.ok((await r.call(once)).state)
 r.time+=120000
 await r.call(enable)
 assert.ok((await r.call({op:'change',action:'resume',confirmed:true,taskId:r.saved.tasks[0].id})).error)
 assert.ok((await r.call({...create,schedule:'cron',minutes:undefined,cron:'*/5 * * * *'})).state)
 r.time=r.saved.tasks[1].next
 r.lost=true
 await r.call(tick)
 await r.call(tick)
 assert.equal(r.sent.length,1)
 assert.equal(r.saved.tasks[1].closed,true)
 assert.ok(!r.saved.tasks[1].status.includes('private'))
})
test('explicit legacy import is paused, no legacy targets, monitor baseline and changed result only',async t=>{
 const root=mkdtempSync(join(tmpdir(),'task-import-'))
 t.after(()=>rmSync(root,{recursive:true,force:true}))
 mkdirSync(join(root,'.local'))
 const path=join(root,'.local','desk.json')
 const r=rig()
 const old={name:'old',mode:'skydive',minutes:1,target:'old-target',prompt:'prompt',enabled:true,
            expires:r.time+600000,next:r.time+30000,history:[]}
 const rows=[{...old,id:'m',schedule:'monitor',limit:2,submitted:0,at:{},cron:[],expires:'invalid'},
             {...old,id:'r',schedule:'once',mode:'reminder',submitted:'invalid',limit:['invalid'],at:1,cron:0},
             {...old,id:'g',schedule:'once',mode:'project'},
             {...old,id:'unknown',schedule:'once',limit:1,submitted:0,sending:true}]
 writeFileSync(join(root,'package.json'),JSON.stringify({name:'videocallyourpc'}))
 writeFileSync(path,JSON.stringify({tasks:rows,devices:[{secret:'private'}]}))
 const action={op:'import',path,confirmed:true}
 assert.ok((await r.call(action)).error)
 assert.ok((await r.call({...action,admin:true})).state)
 assert.ok(r.saved.tasks.every(t=>!t.enabled && !t.target))
 for(const field of ['at','cron','expires'])assert.ok(!Object.hasOwn(r.saved.tasks[0],field))
 for(const field of ['at','cron','submitted','limit'])assert.ok(!Object.hasOwn(r.saved.tasks[1],field))
 assert.ok(!JSON.stringify(r.saved).includes('private'))
 assert.ok((await r.call({...action,admin:true})).error)
 await r.call(enable)
 await r.call({op:'sync',ids:[phone]})
 const resume={op:'change',action:'resume',confirmed:true}
 assert.ok((await r.call({...resume,taskId:'unknown'})).error)
 for (const taskId of ['r','g','m']) {
  assert.ok((await r.call({...resume,taskId,target:taskId==='m'?phone:null})).state)
 }
 assert.ok((await r.call({op:'change',action:'cancel',taskId:'r'})).state)
 assert.ok((await r.call({...resume,taskId:'r'})).error)
 r.time+=30000
 await r.call(tick)
 assert.equal(r.sent.length,0)
 assert.equal(r.saved.tasks[2].history[0].text,'git')
 assert.ok((await r.call({...resume,taskId:'g'})).error)
 for (const round of [1,2]) {
  r.time=r.saved.tasks[0].next
  await r.call(tick)
  const {marker}=r.saved.tasks[0]
  assert.equal(marker.length,8)
  const result={op:'change',action:'result',taskId:'m',round,result:marker+' value'+round}
  assert.ok((await r.call({...result,round:round+1})).error)
  assert.ok((await r.call({...result,result:'invalid'})).error)
  if (round===2) {
   r.fail=true
   await assert.rejects(r.call(result))
   assert.ok(r.saved.tasks[0].pending && r.saved.inbox.length===0)
   r.fail=false
  }
  const writes=r.writes
  assert.ok((await r.call(result)).state)
  assert.equal(r.writes,writes+1)
  assert.equal(r.saved.inbox.length,round-1)
 }
 assert.equal(r.sent.length,2)
 assert.ok(r.saved.inbox[0].text.endsWith('value2'))
})

test('pre-write contention waits without a send, survives reload, honors gate and original deadline',async()=>{
 for(const reason of ['voiceBusy','generating','occupiedDraft','editorDisabled','notRunning','noWindow']){
  let checks=0
  const r=rig({check:async()=>++checks===1?reason:'ready',archive:assert.fail})
  await r.call(enable);await r.call(create)
  const due=r.saved.tasks[0].next
  r.time=due;await r.call(tick)
  const [waiting]=r.saved.tasks
  assert.match(waiting.status,/等待空闲/)
  assert.equal(waiting.submitted,0);assert.equal(waiting.next,due)
  assert.equal(waiting.retryAt,due+15000)
  assert.deepEqual(r.sent,[])
  r.reload();await r.call(enable)
  r.time+=14999;await r.call(tick)
  assert.equal(checks,1)
  await r.call({...enable,enabled:false})
  r.time++;await r.call(tick);assert.equal(checks,1)
  await r.call(enable);await r.call(tick);await r.call(tick)
  assert.deepEqual(r.sent,[create.prompt]);assert.equal(r.saved.tasks[0].retryAt,null)
 }
 const r=rig({check:async()=> 'generating'})
 await r.call(enable);await r.call(create)
 r.time=r.saved.tasks[0].next+3599999;await r.call(tick)
 r.time++;await r.call(tick)
 assert.equal(r.saved.tasks[0].closed,true);assert.deepEqual(r.sent,[])
})

test('native scheduler archives a matching failed local draft at most once and never dispatches the old text',async()=>{
 for(const failureStage of ['returnUnknown','draft','draftEditor','draftBusy','returnSetup'])
 for(const outcome of ['archived','occupiedDraft','timeout','lostFocus','denied','crash']){
  let archived=0,checks=0
  const r=rig({check:async old=>{
   checks++
   if(checks===1)return 'ready'
   if(checks===2){assert.equal(old,create.prompt);return 'matched:4321'}
   assert.equal(old,undefined)
   return 'occupiedDraft'
  },archive:async(old,pid)=>{
   assert.equal(pid,'4321');assert.equal(old,create.prompt)
   assert.equal(r.saved.tasks[0].archiveUsed,true)
   assert.equal(r.saved.tasks[1].sending,undefined)
   archived++
   if(outcome==='crash')throw Error('test')
   return outcome
  }})
  await r.call(enable);await r.call(create)
  r.failureStage=failureStage
  r.lost=true;r.time+=120000;await r.call(tick)
  assert.equal(r.saved.tasks[0].closed,true)
  r.lost=false;r.time++;r.reload()
  await r.call(enable);await r.call({...create,prompt:'fresh'})
  r.time+=120000;await r.call(tick)
  r.reload();await r.call(enable);r.time+=20000;await r.call(tick)
  assert.equal(archived,1)
  const [previous,current]=r.saved.tasks
  assert.equal(previous.prompt,create.prompt);assert.equal(previous.submitted,0)
  assert.ok(previous.closed);assert.match(previous.status,failureStage==='returnUnknown'?/不自动重发/:/草稿/)
  assert.deepEqual(r.sent,outcome==='archived'?[create.prompt,'fresh']:[create.prompt])
  assert.equal(current.submitted,outcome==='archived'?1:0)
  assert.deepEqual(r.saved.inbox,[])
 }
})

test('no recovery authority from an imported, stale, changed, duplicate, revoked or successful task',async()=>{
 for(const patch of [{imported:true},{revoked:true},{archiveUsed:true},{status:'other'},{schedule:'monitor'},
                      {closed:false},{successful:true},{old:true},{same:true},{changed:true}]){
  let previous
  const r=rig({check:async old=>{previous=old;return r.sent.length?'occupiedDraft':'ready'},archive:assert.fail})
  await r.call(enable);await r.call(create)
  r.lost=!patch.successful;r.time+=120000;await r.call(tick)
  Object.assign(r.saved.tasks[0],patch)
  r.reload();await r.call(enable)
  r.time+=patch.old?86400000:1
  await r.call({...create,prompt:patch.same?create.prompt:'new'})
  r.time+=120000;await r.call(tick)
  assert.equal(previous,patch.changed?create.prompt:undefined)
  assert.deepEqual(r.sent,[create.prompt])
  assert.match(r.saved.tasks[1].status,/已有草稿/)
  await r.call({op:'change',action:'pause',taskId:r.saved.tasks[1].id})
  r.time+=60000;await r.call(tick)
  assert.deepEqual(r.sent,[create.prompt])
 }
})

test('a new draft invalidates old ownership; only definite pre-write contention may retry archive',async()=>{
 for(const stage of ['occupiedDraft','voiceBusy','generating']){
  let archives=0,checks=0
  const r=rig({check:async old=>{
   if(++checks===1)return 'ready'
   if(checks===2)return stage==='occupiedDraft'?stage:'matched:4321'
   assert.equal(old,stage==='occupiedDraft'?undefined:create.prompt)
   return old?'matched:4321':'occupiedDraft'
  },archive:async()=>++archives===1?stage:'archived'})
  await r.call(enable);await r.call(create)
  r.lost=true;r.time+=120000;await r.call(tick)
  r.lost=false;r.time++;await r.call({...create,prompt:'new'})
  r.time+=120000;await r.call(tick)
  r.reload();await r.call(enable);r.time+=15000;await r.call(tick)
  assert.equal(archives,stage==='occupiedDraft'?0:2)
  assert.deepEqual(r.sent,stage==='occupiedDraft'?[create.prompt]:[create.prompt,'new'])
 }
})
