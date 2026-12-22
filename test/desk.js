import test from 'node:test'
import assert from 'node:assert/strict'
import {mkdtempSync,readFileSync,rmSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {createDesk,cookie,message} from '../desk.js'
import {createTasks,createSkydiveDispatcher} from '../tasks.js'
import {cronPlan} from '../cron.js'
import {notificationRelay,phoneConfig} from '../network.js'
import {sampleVideo,lanAlternative} from '../public/connection.js'
import {observe,startReport} from '../signaling.js'

const task={action:'create',minutes:5,hours:1,name:'项目',prompt:'检查进展',mode:'project'}
test('persistent trust stores only the digest, limits the inbox and revokes across restarts',t=>{
 const dir=mkdtempSync(join(tmpdir(),'vcpc-'))
 t.after(()=>rmSync(dir,{recursive:true,force:true}))
 const file=join(dir,'desk.json')
 const a=createDesk(file)
 const {key,id}=a.remember('我的手机')
 const other=a.remember('另一台')
 assert.equal(a.device(id).direct,undefined)
 assert.throws(()=>a.setDirect('invalid','open'))
 assert.throws(()=>a.setDirect(id,'voice','default'))
 a.setDirect(id,'voice','chosen-sink')
 assert.equal(createDesk(file).identify(cookie(key)).direct.mode,'voice')
 assert.equal(a.device(other.id).direct,undefined)
 assert.doesNotMatch(JSON.stringify(a.list()),/chosen-sink/)
 a.setDirect(id,'off')
 assert.equal(createDesk(file).device(id).direct,undefined)
 assert.match(cookie(key),/Secure; HttpOnly; Path=\/; SameSite=Strict/)
 assert.equal(a.identify(cookie('invalid')),undefined)
 assert.ok(!readFileSync(file,'utf8').includes(key))
 a.tasks.change({...task,target:id})
 for(let i=0;i<24;i++)a.notify(id,String(i))
 const b=createDesk(file)
 assert.equal(b.identify(cookie(key)).inbox.length,20)
 assert.equal(b.identify(cookie(other.key)).inbox.length,0)
 assert.ok(!JSON.stringify(b.list()).includes('hash'))
 b.revoke(id)
 const c=createDesk(file)
 assert.equal(c.identify(cookie(key)),undefined)
 assert.equal(c.tasks.list()[0].enabled,false)
 assert.throws(()=>c.tasks.change({action:'resume',taskId:c.tasks.list()[0].id}))
})
test('project scheduler establishes a baseline, skips duplicate runs and only notifies on changes',async()=>{
 let now=0,key='a',calls=0
 const alerts=[]
 const tasks=createTasks({db:{tasks:[]},save(){},now:()=>now,device:()=>true,notify:(id,text)=>alerts.push(text),
  snapshot:async()=>{calls++;return {key,text:key}}})
 assert.throws(()=>tasks.change({...task,minutes:60}))
 tasks.change({...task,target:'a'})
 const t=tasks.list()[0]
 await Promise.all([tasks.tick(),tasks.tick()])
 assert.equal(calls,1)
 now=300000;await tasks.tick()
 assert.equal(alerts.length,0)
 key='b';now*=2;await tasks.tick()
 assert.equal(alerts.length,1)
 tasks.change({action:'pause',taskId:t.id})
 key='c';now+=300000;await tasks.tick()
 assert.equal(calls,3)
 tasks.change({action:'resume',taskId:t.id})
 await tasks.tick()
 assert.equal(alerts.length,2)
 now=t.expires;await tasks.tick()
 assert.equal(t.enabled,false)
 tasks.change({action:'delete',taskId:t.id})
 assert.equal(tasks.list().length,0)
})
test('legacy Skydive records still defer in calls, wait for a result and pause on timeout',async()=>{
 let now=0,busy=true
 const sent=[],alerts=[]
 const options={db:{tasks:[]},now:()=>now,save(){},notify:(id,text)=>alerts.push(text),device:()=>true,isBusy:()=>busy}
 const job={...task,mode:'skydive',target:'phone'}
 assert.throws(()=>createTasks(options).change(job))
 const tasks=createTasks({...options,dispatch:async v=>sent.push(v)})
 options.db.tasks.push({...job,id:'previous',enabled:true,next:300000,expires:3600000,history:[]})
 assert.throws(()=>tasks.change(job))
 const t=tasks.list()[0]
 now=t.next;await tasks.tick()
 assert.equal(sent.length,0)
 busy=false;await tasks.tick()
 assert.match(sent[0],/检查进展/)
 now=t.next;await tasks.tick()
 assert.equal(sent.length,1)
 assert.equal(alerts.length,0)
 tasks.change({action:'result',taskId:t.id,result:'已完成'})
 assert.equal(alerts.length,1)
 assert.throws(()=>tasks.change({action:'result',taskId:t.id,result:'重复'}))
 now=t.next;await tasks.tick()
 tasks.change({action:'result',taskId:t.id,result:'已完成'})
 assert.equal(alerts.length,1)
 now=t.next;await tasks.tick()
 now=t.pending;await tasks.tick()
 assert.equal(t.enabled,false)
 assert.equal(sent.length,3)
})
test('private overlay support, no wildcard or public bind, no plaintext relay',()=>{
 for(const ip of ['0.0.0.0','8.8.8.8','100.128.0.1'])assert.throws(()=>phoneConfig(ip,{}))
 assert.equal(phoneConfig('100.64.0.3',{}).origin,'https://100.64.0.3:18443')
 const c={candidate:'candidate:2 1 udp 1 name.local 8000 typ host'}
 assert.ok(lanAlternative(c,'100.127.0.1'))
 assert.equal(lanAlternative(c,'100.128.0.1'),undefined)
 assert.throws(()=>phoneConfig('10.0.0.1',{VC_HOSTNAME:'test.internal'}))
 assert.throws(()=>notificationRelay('http://example.org/'))
 assert.equal(notificationRelay(''),undefined)
})
test('voice, ring and audio metrics never place arbitrary content in reports',()=>{
 assert.deepEqual(message('ring','ignored'),{kind:'ring'})
 assert.throws(()=>message('voice',' '))
 assert.throws(()=>message('voice','a'.repeat(301)))
 const stats=new Map([
  ['a',{kind:'audio',type:'outbound-rtp',packetsSent:2,bytesSent:10}],
  ['b',{kind:'audio',type:'inbound-rtp',packetsReceived:3,bytesReceived:200}],
  ['c',{kind:'audio',type:'media-source',audioLevel:0.53}]
 ])
 const report=startReport(Date.now())
 observe(report,'phone',{...sampleVideo(stats,false),...message('voice','private'),talk:'speaking',playback:'playing'})
 assert.equal(report.phone.audioPacketsReceived,3)
 assert.equal(report.phone.audioPacketsSent,2)
 assert.equal(report.phone.bytesReceived,undefined)
 assert.equal(report.phone.inputLevel,53)
 assert.doesNotMatch(JSON.stringify(report),/private/)
})
test('board replies are limited, stripped of extras and excluded from diagnostics',()=>{
 const box={tool:'box',xy:[8,18,400,500],color:'#142d38',size:5}
 const draw=value=>message('board',undefined,value)
 const board=draw([{...box,extra:'never send',label:'hidden'}])
 assert.deepEqual(board,{kind:'board',drawing:[box]})
 for(const invalid of [[],[null],[{...box,tool:'erase'}],[{...box,color:'url(x)'}],
  [{...box,size:999}],[{...box,xy:[0,12,1081,720]}],[{...box,tool:'pen',xy:Array(8802).fill(1)}],
  Array(129).fill(box),[{...box,tool:'text',xy:[10,10],label:'x'.repeat(61)}]]){
  assert.throws(()=>draw(invalid))
 }
 const report=startReport(Date.now())
 observe(report,'host',board)
 assert.doesNotMatch(JSON.stringify(report),/drawing|142d38/)
})

const onceJob={action:'create',schedule:'once',mode:'reminder',name:'提醒',prompt:'复核测试结果',minutes:2}
test('two-minute local reminder survives restart, fires once and never submits its text',async t=>{
 const dir=mkdtempSync(join(tmpdir(),'vcpc-once-'))
 t.after(()=>rmSync(dir,{recursive:true,force:true}))
 const file=join(dir,'desk.json')
 let now=10000,calls=0
 const unexpected=async()=>{calls++;throw Error('unexpected effect')}
 const load=()=>createDesk(file,{now:()=>now,push:unexpected,snapshot:unexpected,dispatch:unexpected}).tasks
 const tasks=load()
 tasks.change(onceJob)
 const [job]=tasks.list()
 const taskId=job.id
 assert.equal(job.next,130000)
 for(const action of ['run','pause','resume','result','read'])assert.throws(()=>tasks.change({action,taskId}))
 now=job.next-1
 await tasks.tick()
 assert.deepEqual(job.history,[])
 now++
 const live=load()
 await Promise.all([live.tick(),live.tick()])
 const reopened=load()
 const [done]=reopened.list()
 assert.deepEqual(done.history,[{at:now,text:onceJob.prompt}])
 assert.equal(done.enabled,false)
 assert.equal(done.unread,true)
 assert.equal(done.status,'已触发')
 for(const action of ['run','pause','resume','result','cancel'])assert.throws(()=>reopened.change({action,taskId}))
 reopened.change({action:'read',taskId})
 now+=86400000
 const after=load()
 await after.tick()
 assert.equal(after.list()[0].history.length,1)
 assert.equal(after.list()[0].unread,false)
 assert.equal(calls,0)
})
test('once jobs stay local, honor cancellation, missed deadlines and failure, with no retry',async()=>{
 let now=0,calls=0,effects=0
 const external=()=>{effects++}
 const tasks=createTasks({db:{tasks:[]},now:()=>now,save(){},device:()=>true,dispatch:external,notify:external,
  snapshot:async()=>{calls++;if(calls===2)throw Error();return {text:'版本 123 · 0 个变更文件'}}})
 for(const bad of [{schedule:'bad'},{mode:'skydive'},{mode:'codex'},{target:'phone'},{hours:1},
  {minutes:0},{minutes:1.2},{minutes:'2'},{minutes:1441},{prompt:'  '},{schedule:'interval',hours:1}]){
  assert.throws(()=>tasks.change({...onceJob,...bad}))
 }
 for(let i=0;i<3;i++)tasks.change({...onceJob,mode:'project'})
 const [cancel,success,failed]=tasks.list()
 tasks.change({action:'cancel',taskId:cancel.id})
 await tasks.tick()
 assert.equal(calls,0)
 now=success.expires-1
 await Promise.all([tasks.tick(),tasks.tick()])
 assert.equal(cancel.status,'已取消')
 assert.equal(cancel.history.length,0)
 assert.equal(success.status,'已补触发')
 assert.match(success.history[0].text,/版本 123/)
 assert.equal(failed.status,'触发失败')
 tasks.change({...onceJob,mode:'project'})
 const missed=tasks.list().at(-1)
 now=missed.expires
 await tasks.tick()
 await tasks.tick()
 assert.match(missed.status,/已错过/)
 assert.equal(tasks.list().some(t=>t.enabled),false)
 assert.equal(calls,2)
 assert.equal(effects,0)
})
test('legacy intervals remain periodic alongside a one-shot, and never replay every missed interval',async()=>{
 let now=0,calls=0
 const db={tasks:[]}
 const options={db,now:()=>now,save(){},snapshot:async()=>({text:String(++calls),key:'same'})}
 const tasks=createTasks(options)
 tasks.change(task)
 delete db.tasks[0].schedule
 await tasks.tick()
 tasks.change(onceJob)
 const restart=createTasks(options)
 now=1200000
 await restart.tick()
 await restart.tick()
 assert.equal(calls,2)
 assert.equal(db.tasks[0].next,1500000)
 assert.equal(db.tasks[1].enabled,false)
 assert.equal(db.tasks[1].history.length,1)
})
test('a task deleted while another Git read is in flight never executes',async()=>{
 let now=0,release,sent=0
 const tasks=createTasks({db:{tasks:[]},now:()=>now,save(){},dispatch:async()=>{sent++},
  snapshot:()=>new Promise(resolve=>{release=resolve})})
 tasks.change({...onceJob,mode:'project'})
 tasks.change({...onceJob,minutes:5,mode:'skydive',confirmed:true,limit:1})
 const [first,second]=tasks.list()
 now=second.next
 const work=tasks.tick()
 assert.throws(()=>tasks.change({action:'cancel',taskId:first.id}))
 tasks.change({action:'delete',taskId:second.id})
 release({text:'version'})
 await work
 assert.equal(sent,0)
 assert.equal(tasks.list().length,1)
})
test('unsaved once changes roll back and firing retries only persistence',async()=>{
 let fail=true,now=0,reads=0
 const tasks=createTasks({db:{tasks:[]},now:()=>now,save(){if(fail)throw Error('disk')},
  snapshot:async()=>({text:String(++reads)})})
 assert.throws(()=>tasks.change(onceJob),/disk/)
 assert.equal(tasks.list().length,0)
 fail=false
 tasks.change({...onceJob,mode:'project'})
 const [job]=tasks.list()
 const taskId=job.id
 fail=true
 for(const action of ['cancel','delete'])assert.throws(()=>tasks.change({action,taskId}),/disk/)
 assert.equal(tasks.list()[0].enabled,true)
 now=job.next
 await assert.rejects(tasks.tick(),/disk/)
 assert.equal(job.enabled,true)
 assert.equal(job.history.length,0)
 assert.ok(!job.unread)
 fail=false
 now+=3000
 await tasks.tick()
 assert.equal(reads,1)
 assert.deepEqual(job.history,[{at:job.next,text:'1'}])
 fail=true
 assert.throws(()=>tasks.change({action:'read',taskId}),/disk/)
 assert.equal(job.unread,true)
})

const promptJob={...onceJob,mode:'skydive',limit:1,confirmed:true,prompt:'  请检查测试摘要。\n只汇报本轮。  '}
function simulator(){
 let now=1000,busy=false
 const sent=[],alerts=[]
 const db={tasks:[]}
 const dispatch=async text=>{sent.push(text)}
 const options={db,save(){},now:()=>now,isBusy:()=>busy,dispatch,device:id=>id==='local',
  notify:(id,text)=>alerts.push([id,text])}
 const tasks=createTasks(options)
 return {tasks,sent,alerts,options,dispatch,setTime:v=>{now=v},busy:v=>{busy=v}}
}
test('prompt requires opt-in, confirmation, a bounded schedule and an explicit monitoring target if notifying',()=>{
 const {tasks,options}=simulator()
 assert.throws(()=>createTasks({...options,dispatch:undefined}).change(promptJob))
 for(const invalid of [{limit:2},{limit:0},{limit:undefined},{confirmed:false},{schedule:'invalid'},
  {schedule:'interval',limit:undefined},{schedule:'interval',limit:101},{schedule:'interval',limit:2.5},
  {target:'local'},{hours:2},{prompt:' \n '},{prompt:'hello\0'},{schedule:'monitor'},
  {schedule:'monitor',limit:2,target:'unknown'}])assert.throws(()=>tasks.change({...promptJob,...invalid}))
 assert.equal(tasks.list().length,0)
})
test('exact one-shot prompt at two minutes, no paraphrase or reminder, no replay after restart',async()=>{
 const {tasks,options,setTime,sent,alerts}=simulator()
 tasks.change(promptJob)
 const [t]=tasks.list()
 assert.throws(()=>tasks.change(promptJob))
 assert.throws(()=>tasks.change({action:'run',taskId:t.id}))
 setTime(t.created+119999);await tasks.tick()
 assert.equal(sent.length,0)
 setTime(t.created+120000);await Promise.all([tasks.tick(),tasks.tick()])
 assert.deepEqual(sent,[promptJob.prompt])
 assert.deepEqual(alerts,[])
 assert.equal(t.enabled,false)
 assert.equal(t.submitted,1)
 assert.match(t.status,/执行结果未确认/)
 const restored=createTasks({...options,db:structuredClone(options.db)})
 assert.throws(()=>restored.change({action:'resume',taskId:t.id}))
 await restored.tick()
 assert.equal(sent.length,1)
})
test('prompt cycles skip backlog, respect busy/disabled, pause/resume, stop at limit and never assume completion',async()=>{
 const {tasks,setTime,sent,busy,dispatch}=simulator()
 tasks.change({...promptJob,schedule:'interval',limit:3})
 const [t]=tasks.list(),taskId=t.id
 busy(true);setTime(t.next);await tasks.tick()
 assert.equal(sent.length,0)
 busy(false);tasks.setDispatch(undefined);await tasks.tick()
 assert.equal(sent.length,0)
 const late=t.next+10*60000-1000
 tasks.setDispatch(dispatch);setTime(late);await tasks.tick()
 assert.equal(t.next,late+120000)
 setTime(late+3000)
 await tasks.tick()
 assert.equal(sent.length,1)
 tasks.change({action:'pause',taskId})
 setTime(t.next);await tasks.tick()
 assert.equal(sent.length,1)
 tasks.change({action:'resume',taskId})
 setTime(t.next);await tasks.tick()
 setTime(t.next);await tasks.tick()
 assert.equal(t.enabled,false)
 assert.equal(t.submitted,3)
 assert.deepEqual(sent,Array(3).fill(promptJob.prompt))
 assert.throws(()=>tasks.change({action:'resume',taskId}))
})
test('monitor uses the original prompt with feedback instructions, baseline, matching round and change-only notification',async()=>{
 const {tasks,sent,alerts,setTime}=simulator()
 tasks.change({...promptJob,schedule:'monitor',target:'local',limit:3})
 const [t]=tasks.list()
 for(const [i,result] of ['A','A','B'].entries()){
  setTime(t.next);await tasks.tick();await tasks.tick()
  assert.equal(sent.length,i+1)
  assert.ok(sent[i].startsWith(promptJob.prompt+'\n'))
  assert.match(sent[i],/提交结果/)
  assert.ok(sent[i].includes(t.marker))
  const feedback={action:'result',taskId:t.id,result:t.marker+' '+result}
  assert.throws(()=>tasks.change({...feedback,round:i+1,result:'wrongkey '+result}))
  assert.throws(()=>tasks.change({...feedback,round:i}))
  tasks.change({...feedback,round:i+1})
  assert.throws(()=>tasks.change({...feedback,round:i+1}))
  assert.equal(alerts.length,i===2?1:0)
 }
 assert.equal(t.unread,true)
 assert.equal(t.enabled,false)
 assert.equal(t.history.length,3)
 assert.deepEqual(alerts,[['local',promptJob.name+' · B']])
 tasks.change({taskId:t.id,action:'read'})
 assert.equal(t.unread,false)
})
test('uncertain click, missed deadline, cancellation and monitoring timeout cannot resubmit',async()=>{
 for(const reason of ['uncertain','missed','cancelled','timeout']){
  const {tasks,sent,options,setTime}=simulator()
  if(reason==='uncertain')tasks.setDispatch(async text=>{sent.push(text);throw Error('after click')})
  tasks.change({...promptJob,schedule:'monitor',limit:2})
  const [t]=tasks.list()
  if(reason==='cancelled')tasks.change({action:'cancel',taskId:t.id})
  setTime(t.next+(reason==='missed'?3600000:0));await tasks.tick()
  if(reason==='timeout'){setTime(t.pending);await tasks.tick()}
  assert.equal(t.enabled,false)
  await createTasks(options).tick()
  assert.equal(sent.length,['missed','cancelled'].includes(reason)?0:1)
  assert.throws(()=>tasks.change({action:'resume',taskId:t.id}))
 }
})
test('commit before submission and no blind retry after lost receipt, even across restart',async()=>{
 const {options,setTime,sent}=simulator()
 let saved,failed=false
 const tasks=createTasks({...options,save(){
  if(failed)throw Error('disk')
  saved=structuredClone(options.db)
 }})
 tasks.change(promptJob)
 setTime(tasks.list()[0].next)
 failed=true
 await assert.rejects(tasks.tick(),/disk/)
 assert.equal(sent.length,0)
 failed=false
 tasks.setDispatch(async text=>{
  assert.equal(saved.tasks[0].sending,true)
  sent.push(text)
  failed=true
 })
 await assert.rejects(tasks.tick(),/disk/)
 const restored=createTasks({...options,db:saved})
 await restored.tick()
 assert.equal(sent.length,1)
 assert.equal(restored.list()[0].enabled,false)
 assert.match(restored.list()[0].status,/不明/)
})
test('submission is exclusive, cannot enable/revoke a different dispatcher in flight, and does not revive revoked work',async()=>{
 const {tasks,setTime}=simulator()
 let release
 tasks.setDispatch(()=>new Promise(resolve=>{release=resolve}))
 tasks.change({...promptJob,limit:2,schedule:'monitor',target:'local'})
 const [job]=tasks.list()
 setTime(job.next)
 const work=tasks.tick()
 assert.equal(tasks.submitting,true)
 assert.throws(()=>tasks.setDispatch(undefined))
 tasks.disableFor('local')
 release()
 await work
 assert.equal(tasks.submitting,false)
 assert.equal(job.enabled,false)
 assert.equal(job.pending,undefined)
 assert.equal(job.closed,true)
})

const cronJob={action:'create',mode:'skydive',schedule:'cron',cron:'*/5 * * * *',limit:2,
 prompt:'  只检查当前项目  ',activate:true,confirmed:true}
const local=(m,d,h=0,min=0,sec=0)=>new Date(2026,m-1,d,h,min,sec).getTime()
test('five-field cron supports steps, ranges, lists, calendar edges and day-of-week matching',()=>{
 const next=(rule,start)=>cronPlan(rule,start).next
 assert.equal(next('*/5 * * * *',local(1,1,9,3,45)),local(1,1,9,5))
 assert.equal(next('0 9 * * MON-FRI',local(1,2,9,0)),local(1,5,9,0))
 assert.equal(next('5,30 9-17 * * 1-5',local(1,2,9,5)),local(1,2,9,30))
 assert.equal(next('0 0 1 * 7',local(1,2)),local(1,4))
 assert.equal(next('0 0 29 FEB *',local(1,2)),new Date(2028,1,29).getTime())
 for(const bad of [null,'','@hourly','0 * * * * *','0 0 31 2 *','60 * * * *','*/0 * * * *',
  '5-1 2 * * *','* * * * 8','* * * * *\n','* * * * * echo','? * * * *','*'.repeat(150),
  '0 0 * jan2 *','0 0 * * 0mon','0 0 * * */mon','0-60/7 * * * *'])
  assert.throws(()=>cronPlan(bad))
})
test('unnamed cron tasks can be saved paused without enabling dispatch or submitting',async()=>{
 const {tasks,dispatch,sent,setTime}=simulator()
 tasks.setDispatch(undefined)
 setTime(local(1,1,9,3))
 assert.throws(()=>tasks.change(cronJob))
 tasks.change({...cronJob,activate:false})
 const [t]=tasks.list()
 assert.equal(t.name,'')
 assert.equal(t.enabled,false)
 assert.equal(t.next,null)
 const resume={action:'resume',taskId:t.id,confirmed:true}
 assert.throws(()=>tasks.change(resume))
 tasks.setDispatch(dispatch)
 setTime(local(1,1,10,2))
 await tasks.tick()
 assert.deepEqual(sent,[])
 assert.throws(()=>tasks.change({...resume,confirmed:false}))
 tasks.change(resume)
 assert.equal(t.next,local(1,1,10,5))
 setTime(t.next-1);await tasks.tick()
 assert.deepEqual(sent,[])
 setTime(t.next+60000);await tasks.tick()
 assert.equal(t.next,local(1,1,10,10))
 assert.deepEqual(sent,[cronJob.prompt])
 tasks.change({action:'pause',taskId:t.id})
 setTime(local(1,1,10,12));await tasks.tick()
 tasks.change(resume)
 assert.equal(t.next,local(1,1,10,15))
 setTime(t.next);await Promise.all([tasks.tick(),tasks.tick()])
 assert.deepEqual(sent,[cronJob.prompt,cronJob.prompt])
 assert.equal(t.enabled,false)
 assert.throws(()=>tasks.change(resume))
})
test('cron validation and restart preserve prompt, limit, activation and failure boundaries',async()=>{
 const {tasks,options,sent,setTime}=simulator()
 for(const invalid of [{confirmed:false},{activate:'false'},{activate:undefined},{cron:'0 59 * * *'},
   {limit:0},{limit:101},{prompt:' '},{target:'local'},{minutes:2},{name:'x'.repeat(61)}])
  assert.throws(()=>tasks.change({...cronJob,...invalid}))
 tasks.change({...cronJob,name:'  ',limit:1})
 assert.throws(()=>tasks.change(cronJob))
 const [t]=tasks.list()
 const restored=createTasks({...options,db:structuredClone(options.db)})
 setTime(t.next)
 await restored.tick()
 await restored.tick()
 assert.equal(restored.list()[0].closed,true)
 assert.deepEqual(sent,[cronJob.prompt])
})

const periodJob={...cronJob,cron:undefined,schedule:'period',minutes:2}
const timedJob={...cronJob,cron:undefined,schedule:'timed',limit:1,at:'2026-01-02T10:10'}
test('relative minutes start at activation and restart after each successful submission',async()=>{
 const {tasks,setTime,sent}=simulator()
 setTime(local(1,2,10,3,35))
 for(const invalid of [{minutes:0},{minutes:1.1},{minutes:1441},{cron:'* * * * *'},{at:timedJob.at}]){
  assert.throws(()=>tasks.change({...periodJob,...invalid}))
 }
 tasks.change({...periodJob,activate:false})
 const [job]=tasks.list()
 assert.equal(job.next,null)
 setTime(local(1,2,10,7,35))
 const resume={action:'resume',taskId:job.id}
 assert.throws(()=>tasks.change(resume))
 tasks.change({...resume,confirmed:true})
 assert.equal(job.next,local(1,2,10,9,35))
 setTime(job.next-1);await tasks.tick()
 assert.deepEqual(sent,[])
 setTime(job.next+2000);await tasks.tick()
 assert.equal(job.next,local(1,2,10,11,37))
 setTime(job.next);await tasks.tick();await tasks.tick()
 assert.deepEqual(sent,[periodJob.prompt,periodJob.prompt])
 assert.equal(job.closed,true)
})
test('local date/time is single-use, validated and never shifted by resume',async()=>{
 const {tasks,setTime,sent}=simulator()
 setTime(local(1,2,10,3))
 for(const invalid of [{at:'2026-01-02T10:03'},{at:'2026-02-29T12:00'},{at:'2026-01-02T25:00'},
  {at:'2026-01-02T10:10Z'},{at:''},{limit:2},{minutes:10},{cron:'* * * * *'}]){
  assert.throws(()=>tasks.change({...timedJob,...invalid}))
 }
 tasks.change({...timedJob,activate:false})
 tasks.change(timedJob)
 const [paused,t]=tasks.list()
 tasks.change({action:'pause',taskId:t.id})
 setTime(local(1,2,10,9))
 tasks.change({action:'resume',taskId:t.id,confirmed:true})
 assert.equal(t.next,local(1,2,10,10))
 setTime(t.next-1);await tasks.tick()
 assert.deepEqual(sent,[])
 setTime(t.next);await tasks.tick();await tasks.tick()
 assert.deepEqual(sent,[timedJob.prompt])
 assert.equal(t.closed,true)
 assert.throws(()=>tasks.change({action:'resume',taskId:paused.id,confirmed:true}),/已过/)
 assert.equal(paused.enabled,false)
})
test('sanitized UI failures distinguish lookup, unsent draft and uncertain click, without replay',async()=>{
 for(const [stage,message] of [['error:process:-1728',/查找进程.*-1728.*未提交/],
  ['error:session:-25211',/读取会话菜单.*辅助功能.*未提交/],['error:window:-1743',/自动化权限.*未提交/],
  ['error:write:-10006',/未点击发送/],['error:verify:-1728',/检查草稿/],
  ['error:click:-1728',/状态不明/],['error:receipt:-25211',/不自动重发/],['error:private:123',/状态不明/],
  ['background',/切到前台.*未输入/],['unfocused',/未获得焦点/],['lostFocus',/焦点已改变.*草稿/],
  ['returnDenied',/辅助功能权限/],['returnUnknown',/回车.*不自动重发/],['helper',/未提交/],
  ['returnDraft',/原文仍在输入框.*不自动重发/],['returnChanged',/内容发生变化.*不自动重发/],
  ['error:input:-1700',/读取指令.*未提交/],['noWindow',/窗口.*未提交/],['notRunning',/进程.*未提交/],
  ['draftEditor',/已写入.*输入框未就绪/],['draftBusy',/已写入.*生成/],['draftAmbiguous',/不唯一/],
  ['noButton',/没有找到发送按钮.*草稿/],['disabledButton',/按钮不可用.*草稿/],['mismatch',/不一致.*草稿/]]){
  const {tasks,setTime}=simulator()
  let calls=0
  tasks.setDispatch(async()=>{calls++;throw Object.assign(Error('private'),{stage})})
  tasks.change(periodJob)
  const [t]=tasks.list()
  setTime(t.next);await tasks.tick();await tasks.tick()
  assert.equal(calls,1)
  assert.equal(t.closed,true)
  assert.equal(t.submitted,0)
  assert.match(t.status,message)
  assert.doesNotMatch(JSON.stringify(t.history),/private/)
 }
})

test('foreground dispatch scopes Return to the verified PID and preserves prompt bytes on stdin',async()=>{
 const prompt='  这是一条模拟指令。\n第二行  '
 const calls=[]
 const dispatch=createSkydiveDispatcher(async()=>calls.push('prepare'),async(command,args,stdin)=>{
  calls.push({command,args,stdin})
  return calls.length===2?'return:421':'sent'
 })
 const {tasks,setTime}=simulator()
 tasks.setDispatch(dispatch)
 tasks.change({...periodJob,prompt,limit:1})
 const [job]=tasks.list()
 setTime(job.next)
 await tasks.tick();await tasks.tick()
 assert.deepEqual(calls,['prepare',
  {command:'/usr/bin/osascript',args:['task.applescript','submit'],stdin:prompt},
  {command:'.local/skydive-return',args:['421'],stdin:prompt}])
 assert.equal(job.submitted,1)
 assert.match(job.status,/定向回车.*执行结果未确认/)
})
test('no Return after button, focus failure, invalid handoff, or loss of receipt',async()=>{
 for(const first of ['sent','lostFocus','background','busy','unfocused','mismatch','noButton','disabledButton',
  'error:click:-1728','uncertain','return:0','return:-1','return:123 other','return:123\n456','return:4']){
  let attempts=0
  const dispatch=createSkydiveDispatcher(async()=>{},async()=>++attempts===1?first:'returnUnknown')
  if(first==='sent')assert.equal(await dispatch('test'),'button')
  else await assert.rejects(dispatch('test'),e=>e.stage===(first==='return:4'?'returnUnknown':first))
  assert.equal(attempts,first==='return:4'?2:1)
 }
 let writes=0
 const unavailable=createSkydiveDispatcher(async()=>{throw Error('build')},async()=>writes++)
 await assert.rejects(unavailable('test'),e=>e.stage==='helper')
 await assert.rejects(unavailable('  '),e=>e.stage==='invalidInput')
 assert.equal(writes,0)
})

test('read-only checks and archive keep text off argv and never invoke submit',async()=>{
 const {skydiveInput}=await import('../tasks.js')
 const calls=[]
 const io=skydiveInput(async(command,args,stdin)=>calls.push({command,args,stdin}))
 const original='  本机模拟草稿\n第二行'
 await io.check();await io.check(original);await io.archive(original,'42')
 assert.deepEqual(calls.map(c=>[c.args,c.stdin]),[
  [['task.applescript'],''],[['task.applescript','compare'],original],
  [['task.applescript','archive','42'],original]])
 assert.ok(calls.every(c=>c.command==='/usr/bin/osascript'))
})

test('the archive PID is pinned through submit and a mismatched handoff cannot send Return',async()=>{
 const calls=[]
 const dispatch=createSkydiveDispatcher(async()=>{},async(command,args)=>{
  calls.push(args);return 'return:99'
 })
 await assert.rejects(dispatch('next','42'),e=>e.stage==='lostFocus')
 await assert.rejects(dispatch('next','42x'),e=>e.stage==='invalidInput')
 assert.deepEqual(calls,[['task.applescript','submit','42']])
})

test('loss between preflight and writing can wait; after writing the same task never runs again',async()=>{
 for(const stage of ['noWindow','notRunning','processChanged','occupiedDraft','draft','draftProcess','draftWindow','draftEditor','draftAmbiguous','draftBusy','draftVoice','returnSetup','returnDraft','returnUnknown','timeout']){
  let calls=0,time=100
  const tasks=createTasks({db:{tasks:[]},save(){},now:()=>time,input:{check:async()=>'ready'},
   dispatch:async()=>{if(++calls===1)throw Object.assign(Error('synthetic'),{stage});return 'button'}})
  tasks.change({...periodJob,limit:1})
  const [job]=tasks.list()
  time=job.next;await tasks.tick()
  const safe=['noWindow','notRunning','processChanged','occupiedDraft'].includes(stage)
  assert.equal(job.sending,false);assert.equal(job.enabled,safe)
  time+=14999;await tasks.tick();assert.equal(calls,1)
  time++;await tasks.tick();await tasks.tick()
  assert.equal(job.submitted,safe?1:0);assert.equal(calls,safe?2:1)
 }
})
