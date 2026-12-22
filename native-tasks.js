// Local-only child. No ports, credentials, remote commands or automatic enable.
// The Mac grants one tick at a time while it owns the Skydive input interlock.
import {DatabaseSync} from 'node:sqlite'
import {lstatSync, mkdirSync, readFileSync, realpathSync} from 'node:fs'
import {dirname, join, basename} from 'node:path'
import {fileURLToPath} from 'node:url'
import {createInterface} from 'node:readline'
import {randomUUID} from 'node:crypto'
import {createTasks, createSkydiveDispatcher, inspectSkydive, projectSnapshot, skydiveInput} from './tasks.js'
import {taskPlan, schedules} from './cron.js'

function requireState(ok) {
 if (!ok) throw Error('invalid')
}

function openStore(directory) {
 process.umask(0o077)
 mkdirSync(directory,{recursive:true,mode:0o700})
 const parent=lstatSync(directory)
 requireState(parent.isDirectory() && parent.uid===process.getuid() && !(parent.mode&0o077))
 const path=join(directory,'tasks-v1.sqlite')
 const file=lstatSync(path,{throwIfNoEntry:false})
 if (file) requireState(file.isFile() && file.nlink===1 && file.uid===parent.uid && !(file.mode&0o077) && file.size>0)
 const db=new DatabaseSync(path)
 try {
  db.exec('PRAGMA trusted_schema=OFF; PRAGMA locking_mode=EXCLUSIVE; PRAGMA synchronous=FULL; BEGIN EXCLUSIVE')
  if (!file) {
   db.exec('CREATE TABLE state(id INTEGER PRIMARY KEY CHECK(id=1), value TEXT NOT NULL) STRICT')
   db.prepare('INSERT INTO state VALUES(1,?)').run('{"version":1,"tasks":[],"inbox":[]}')
  }
  const data=JSON.parse(db.prepare('SELECT value FROM state WHERE id=1').get().value)
  requireState(data.version===1 && Array.isArray(data.tasks) && Array.isArray(data.inbox))
  db.exec('COMMIT')
  const statement=db.prepare('UPDATE state SET value=? WHERE id=1')
  return {data, close:()=>db.close(), save:next=>requireState(statement.run(JSON.stringify(next)).changes===1)}
 } catch(error) { db.close();throw error }
}

// Only the task subset is imported after an explicit local action. Browser
// cookies, direct grants, targets and device identities never migrate.
function legacy(path,now) {
 const root=dirname(dirname(path))
 const file=lstatSync(path)
 const settings=basename(path)==='task-settings-v1.json'
 requireState(file.isFile() && file.uid===process.getuid() && file.size<=5*1024*1024 &&
              (settings ? file.nlink===1 && !(file.mode&0o077) :
               basename(path)==='desk.json' && basename(dirname(path))==='.local'))
 const data=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(readFileSync(path)))
 if (settings) requireState(data.version===1 && data.kind==='vcpc-settings')
 const list=data.tasks
 requireState(Array.isArray(list) && list.length>0 && list.length<=30)
 const result=list.map(source=>{
  const {id,name,prompt,mode,minutes,limit,submitted,at,cron,expires}=source
  const schedule=source.schedule??'interval'
  requireState(typeof mode==='string' && typeof schedule==='string')
  requireState(typeof id==='string' && /^[\w-]{1,80}$/.test(id) && typeof name==='string' && name.length<=60 && !name.includes('\0') &&
    typeof prompt==='string' && prompt.length<=1800 && !prompt.includes('\0') && prompt.trim())
  requireState(name.isWellFormed() && prompt.isWellFormed())
  const modern=schedules.includes(schedule)
  const fields={}
  if (settings) requireState(modern && submitted===0 &&
   Object.keys(source).every(k=>['id','name','prompt','mode','minutes','limit','submitted','at','cron','schedule'].includes(k)))
  if (modern) {
   requireState(mode==='skydive')
   if (schedule==='timed') requireState(limit===1)
   const {next,...plan}=taskPlan({minutes,cron,at,schedule},schedule==='timed'?0:now)
   Object.assign(fields,plan)
  } else {
   requireState(Number.isInteger(minutes) && minutes>=1 && minutes<=1440)
   requireState(({reminder:['once'],project:['once','interval'],skydive:['interval','once','monitor']})[mode]?.includes(schedule))
   fields.minutes=minutes
  }
  if (mode==='skydive' && (modern || limit!=null)) {
   requireState(Number.isInteger(limit) && limit>=1 && limit<=100 &&
                Number.isInteger(submitted) && submitted>=0 && submitted<=limit)
   Object.assign(fields,{limit,submitted})
  } else {
   requireState(Number.isSafeInteger(expires) && !modern)
   fields.expires=expires
  }
  const history=(source.history||[]).slice(0,12).map(({at,text})=>{
   requireState(Number.isSafeInteger(at) && typeof text==='string' && text.isWellFormed() && text.length<=2000)
   return {at,text}
  })
  const unknown=!!(source.sending || source.pending)
  const closed=unknown || !!source.closed || !!(fields.limit && fields.submitted>=fields.limit) ||
    (schedule==='once' && !source.enabled)
  const task={id,mode,schedule,name,prompt,...fields,enabled:false,closed,
              status:unknown?'上次执行结果未知，不再提交':closed?'旧任务已结束':'已导入 · 暂停',
              target:null,history,imported:true,next:null,unread:unknown}
  if (schedule==='once') {
   requireState(Number.isSafeInteger(source.next))
   task.next=source.next
  }
  if (mode==='project') {
   requireState(JSON.parse(readFileSync(join(root,'package.json'),'utf8')).name==='videocallyourpc')
   task.project=root
   if (typeof source.key==='string' && /^[0-9a-f]{64}$/.test(source.key)) task.key=source.key
  }
  if (typeof source.last==='string' && source.last.length<=300) {
   requireState(source.last.isWellFormed())
   task.last=source.last
  }
  return task
 })
 return result
}

export function nativeScheduler({store,now=Date.now,dispatch,probe,input:skydive,snapshot=projectSnapshot}) {
 const db=store.data
 let peers=new Set(),blocked=true,changed=false,suspended=true
 const device=id=>typeof id==='string' && peers.has(id)
 function enqueue(inbox,t,text) {
  if (!device(t.target)) return inbox
  const item={id:randomUUID(),recipient:t.target,task:t.id,text:text.replaceAll('\0','').slice(0,380).toWellFormed(),at:now()}
  const older=inbox.filter(i=>i.recipient===t.target)
  if (older.length>=20) inbox=inbox.filter(i=>i!==older[0])
  return [...inbox,item]
 }
 // The submission receipt and next deadline share a single durable write.
 // Never forward task prompts or claim that Skydive finished.
 function save() {
  let inbox=db.inbox
  const changes=new Map()
  for (const t of db.tasks) {
   if (t.sending || t.revoked) changes.set(t,{deliveryID:null,delivered:null})
   if (t.noticeRound===t.submitted && t.submitted>(t.receipted||0) && device(t.target) &&
       !t.sending && !t.pending && !t.revoked) {
    inbox=enqueue(inbox,t,(t.name||'未命名任务')+' · '+(t.schedule==='monitor'?t.last:t.status))
    changes.set(t,{receipted:t.submitted,deliveryID:inbox.at(-1).id,delivered:null})
   }
  }
  const tasks=db.tasks.map(t=>changes.has(t)?{...t,...changes.get(t)}:t)
  store.save({version:1,tasks,inbox})
  for (const [task,patch] of changes) Object.assign(task,patch)
  db.inbox=inbox
  changed=true
 }
 const engine=createTasks({db,save,receiptTargets:true,now,device,isBusy:()=>blocked,input:skydive,
  isSuspended:t=>suspended && !!t.target,
  snapshot,
  notify:(id,text,taskId)=>{
   const t=db.tasks.find(t=>t.target===id && t.id===taskId)
   if (!t || !device(id) || t.schedule==='monitor') return
   db.inbox=enqueue(db.inbox,t,text)
   t.deliveryID=db.inbox.at(-1).id
   t.delivered=null
   save()
  }})
 function sync(ids) {
  requireState(Array.isArray(ids) && ids.length<=128 &&
   ids.every(id=>typeof id==='string' && id.length>0 && id.length<=256))
  peers=new Set(ids)
  suspended=false
  const filtered=db.inbox.filter(item=>device(item.recipient))
  let dirty=filtered.length!==db.inbox.length
  db.inbox=filtered
  for (const t of db.tasks) {
   if (t.target && !device(t.target) && !t.revoked) {
    engine.disableFor(t.target)
    t.revoked=true
    dirty=true
   }
  }
  if (dirty) save()
 }
 function edit(input) {
  const {action,taskId,confirmed,target}=input
  if (action==='create') {
   requireState(schedules.includes(input.schedule) && input.mode==='skydive' && (!target || device(target)))
   if (typeof input.name==='string') requireState(!input.name.includes('\0'))
   return engine.change(input)
  }
  const t=db.tasks.find(t=>t.id===taskId)
  requireState(t && ['pause','resume','read','cancel','delete','result'].includes(action))
  if (action==='resume') {
   requireState(confirmed===true && !t.revoked && !t.closed && !t.enabled &&
                (!t.target || device(t.target)))
   if (t.mode==='skydive') requireState(engine.canDispatch && !db.tasks.some(x=>x.mode==='skydive' && x.enabled))
   const previous=t.target
   if (t.imported && !previous && target) {
    requireState(device(target) && (t.schedule==='monitor' || schedules.includes(t.schedule) || t.schedule==='interval'))
    t.target=target
    t.receipted=t.submitted||0
   }
   try {
    if (t.imported && t.schedule==='once') {
     requireState(t.next>now())
     Object.assign(t,{enabled:true,status:'等待触发'})
     save()
     return
    }
    return engine.change(input)
   } catch(error) { t.target=previous;throw error }
  }
  return engine.change(input)
 }
 function state() {
  return {tasks:db.tasks.map(({project,key,receipted,noticeRound,deliveryID,...visible})=>visible),
          enabled:engine.canDispatch,inbox:db.inbox}
 }
 async function request(input) {
  changed=false
  const {op,admin}=input
  let message,preview
  try {
   switch (op) {
   case 'load': break
   case 'sync': sync(input.ids);break
   case 'suspend': peers.clear();suspended=true;break
   case 'tick':
    blocked=input.allow!==true
    try { await engine.tick() } finally { blocked=true }
    if (!changed) return {}
    break
   case 'inspect':
    requireState(admin===true)
    message=await probe()
    break
   case 'gate':
    requireState(admin===true && typeof input.enabled==='boolean')
    engine.setDispatch(input.enabled?dispatch:undefined)
    break
   case 'preview':
    preview=taskPlan(input,now()).next
    break
   case 'import': {
    requireState(admin===true && input.confirmed===true)
    const items=legacy(input.path,now())
    const all=db.tasks.concat(items)
    requireState(all.length<=30 && new Set(all.map(t=>t.id)).size===all.length)
    // Swift accepts at most 4 MiB per reply. Reserve space for subsequent
    // receipts and scheduler state, measuring escaped JSON bytes before saving.
    requireState(Buffer.byteLength(JSON.stringify({...state(),tasks:all}))<=2*1024*1024)
    db.tasks.push(...items)
    save()
    message='已暂停导入旧任务，原有设备和授权未导入'
    break
   }
   case 'delivered': {
    const item=db.inbox.find(i=>i.id===input.id && i.recipient===input.recipient)
    if (!item || !device(item.recipient)) return {}
    db.inbox=db.inbox.filter(i=>i!==item)
    const task=db.tasks.find(t=>t.id===item.task && t.target===item.recipient)
    if (task && task.deliveryID===item.id) task.delivered=now()
    save()
    break
   }
   case 'change': edit(input);break
   default: throw Error('invalid')
   }
   return {state:state(),message,preview}
  } catch(error) {
   if (error?.fatal) throw error
   // Only fixed, local validation messages. Never surface script stderr,
   // parser errors, file paths, input text, or storage details.
   const message=op==='import'?'请确认旧任务文件有效、未重复导入且总数不超过 30':
    /^[\u4e00-\u9fff]/.test(error.message)&&!error.code?error.message:'未完成操作，请检查任务状态和授权'
   return {error:message}
  }
 }
 return {request,state}
}

function openScheduler(directory) {
 const helper=fileURLToPath(new URL('../../Helpers/skydive-return',import.meta.url))
 const store=openStore(directory)
 const save=store.save
 store.save=next=>{try {save(next)} catch {throw Object.assign(Error('storage'),{fatal:true})}}
 const scheduler=nativeScheduler({store,probe:inspectSkydive,input:skydiveInput(),
  dispatch:createSkydiveDispatcher(async()=>{
   requireState(lstatSync(helper).isFile() && (lstatSync(helper).mode&0o111)!==0)
  },undefined,helper)})
 return {store,scheduler}
}

async function main() {
 const directory=process.argv[2]
 requireState(typeof directory==='string')
 let active
 const lines=createInterface({input:process.stdin,crlfDelay:Infinity})
 try {
  for await (const line of lines) {
   requireState(line.length<=16384)
   const input=JSON.parse(line)
   if (!active) {
    // A second app must not cache a stale snapshot or replay a mutation.
    requireState(input.op==='load')
    try { active=openScheduler(directory) }
    catch (error) {
     const code=error?.errcode & 255
     const unavailable=code===5 || code===6 ? 'busy' : 'store'
     process.stdout.write(JSON.stringify({unavailable})+'\n')
     continue
    }
   }
   const result=await active.scheduler.request(input)
   process.stdout.write(JSON.stringify(result)+'\n')
  }
 } finally {active?.store.close()}
}
function isEntry() {
 try { return !!process.argv[1] && fileURLToPath(import.meta.url)===realpathSync(process.argv[1]) }
 catch { return false }
}
if (isEntry()) {
 process.stdin.once('end',()=>process.exit(0))
 process.on('SIGTERM',()=>process.exit(0))
 main().catch(()=>process.exit(1))
}
