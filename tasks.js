import {execFile} from 'node:child_process'
import {promisify} from 'node:util'
import {lstat} from 'node:fs/promises'
import {createHash,randomUUID} from 'node:crypto'
import {taskPlan,schedules} from './cron.js'
const run=promisify(execFile)

// Read only this checkout. No user text is ever used as a command or path.
export async function projectSnapshot(cwd){
 const git=async args=>(await run('git',['--no-optional-locks','-c','core.fsmonitor=false',...args],
  {cwd,timeout:7000,maxBuffer:512*1024})).stdout
 const head=await git(['rev-parse','--verify','HEAD'])
 const status=await git(['status','--porcelain=v1','-z','--no-renames','--untracked-files=all','--ignore-submodules=all'])
 const paths=status.split('\0').filter(Boolean)
 const hash=createHash('sha256').update(head).update(status)
 // Also detect repeated edits of already-dirty files.
 if(paths.length>3000)throw Error('过多文件')
 for(const entry of paths){
  const meta=await lstat((cwd?cwd+'/':'')+entry.slice(3)).catch(()=>null)
  if(meta)hash.update(meta.mtimeMs+':'+meta.size+';')
 }
 return {key:hash.digest('hex'),text:'版本 '+head.trim().slice(0,8)+' · '+paths.length+' 个变更文件'}
}

async function runInput(command,args,prompt,timeout){
 const child=run(command,args,{timeout})
 const stop=()=>child.child.kill()
 process.once('exit',stop)
 try{
  child.child.stdin.on('error',()=>{})
  child.child.stdin.end(prompt)
  const {stdout}=await child
  return stdout.trim()
 }catch(error){
  return error.killed?'timeout':'script'
 }finally{process.off('exit',stop)}
}
const returnHelper='.local/skydive-return'
async function prepareReturn(){
 const source=await lstat('SkydiveReturn.swift')
 const binary=await lstat(returnHelper).catch(()=>null)
 if(!binary||binary.mtimeMs<source.mtimeMs)
  await run('swiftc',['SkydiveReturn.swift','-o',returnHelper],{timeout:30000})
}
const phases=new Map(Object.entries({input:'读取指令',process:'查找进程',identity:'核对应用',pid:'核对进程',
 session:'读取会话菜单',window:'查找窗口',controls:'读取控件',editor:'定位输入框',read:'检查草稿',
 activate:'将 Skydive 切到前台',focus:'聚焦输入框',archive:'整理上轮草稿',
 write:'写入文字',verify:'核对草稿',click:'点击发送',receipt:'确认发送'}))
const draftReasons=new Map(Object.entries({
 draftProcess:'进程发生变化',draftVoice:'语音状态变化',draftBusy:'会话正在生成',
 draftWindow:'无法确认唯一窗口',draftEditor:'输入框未就绪',draftAmbiguous:'输入框或发送按钮不唯一',
 returnSetup:'无法创建定向回车事件'
}))
function failure(stage,probe=false){
 if(draftReasons.has(stage))return '已写入，'+draftReasons.get(stage)+'，未发送，请检查 Skydive 草稿'
 const match=typeof stage==='string'&&/^error:([a-z]+):(-?\d{1,10})$/.exec(stage)
 if(match&&phases.has(match[1])){
  const [,phase,code]=match
  const hint=code==='-25211'?'辅助功能接口不可用，请核对启动应用的辅助功能权限':
   code==='-1743'?'无法控制 System Events，请核对自动化权限':'请检查 Skydive 窗口状态'
  const state=['click','receipt'].includes(phase)?'提交状态不明，不自动重发':
   ['write','verify'].includes(phase)?'未点击发送，请检查草稿':'未提交'
  return phases.get(phase)+'失败（'+code+'） · '+hint+(probe?'':' · '+state)
 }
 if(stage==='invalidInput')return '无法读取指令'+(probe?'':'，未提交')
 if(stage==='notRunning')return '未找到 Skydive 进程'+(probe?'':'，未提交')
 if(stage==='noWindow')return '未找到 Skydive Launcher 窗口'+(probe?'':'，未提交')
 if(stage==='busy')return '语音、输入框或会话正忙'+(probe?'':'，未提交')
 if(waitReasons.has(stage))return waitReasons.get(stage)+(probe?'':'，未提交')
 if(stage==='unavailable')return '未找到可用的 Skydive 输入框'+(probe?'，请打开输入窗口':'，未提交')
 if(stage==='ambiguous')return 'Skydive 控件不唯一'+(probe?'':'，未提交')
 if(stage==='helper')return '无法准备定向回车工具，未提交'
 if(stage==='background')return 'Skydive 未能切到前台，未输入或提交'
 if(stage==='unfocused')return 'Skydive 输入框未获得焦点，未输入或提交'
 if(stage==='lostFocus')return 'Skydive 焦点已改变，未发送，请检查草稿'
 if(stage==='returnDenied')return '无法向 Skydive 发送回车，请核对辅助功能权限和草稿'
 if(stage==='returnUnknown')return '已向 Skydive 发送回车，提交状态不明，请检查草稿，不自动重发'
 if(stage==='returnDraft')return '已发送回车，原文仍在输入框，未确认提交，不自动重发'
 if(stage==='returnChanged')return '已发送回车，输入框内容发生变化，未确认提交，不自动重发'
 if(stage==='noButton')return '没有找到发送按钮，未点击发送，请检查 Skydive 草稿'
 if(stage==='disabledButton')return '发送按钮不可用，未点击发送，请检查 Skydive 草稿'
 if(stage==='mismatch')return '输入文字与提示词不一致，未点击发送，请检查 Skydive 草稿'
 if(stage==='draft')return '未点击发送，请检查 Skydive 草稿'
 const detail=stage==='timeout'?'检查超时':stage==='script'?'脚本运行失败':''
 return probe?detail||'未能检查输入框':(detail?detail+' · ':'')+'提交状态不明，请检查 Skydive，不自动重发'
}
const waitReasons=new Map(Object.entries({
 voiceBusy:'语音正在使用或会话菜单未就绪',generating:'Skydive 正在生成回复',
 editorDisabled:'输入框暂不可用',occupiedDraft:'输入框已有草稿，已保留',processChanged:'Skydive 进程已变化'
}))
const beforeWriteWait=stage=>waitReasons.get(stage)||
 (stage==='noWindow'||stage==='notRunning'?failure(stage,true):undefined)
export function skydiveInput(invoke=runInput){
 return {
  check:previous=>invoke('/usr/bin/osascript',previous?['task.applescript','compare']:['task.applescript'],previous||'',5000),
  archive:(previous,pid)=>invoke('/usr/bin/osascript',['task.applescript','archive',pid],previous,8000)
 }
}
export async function inspectSkydive(){
 const stage=await skydiveInput().check()
 return stage==='ready'?'可见唯一空输入框，未输入或发送文字':failure(stage,true)
}
export function createSkydiveDispatcher(prepare=prepareReturn,invoke=runInput,helper=returnHelper){
 return async (prompt,pinnedPID)=>{
  const fail=stage=>{throw Object.assign(Error('未确认发送'),{stage})}
  if(typeof prompt!=='string'||!prompt.trim()||prompt.includes('\0'))fail('invalidInput')
  try{await prepare()}catch{fail('helper')}
  const args=['task.applescript','submit']
  if(pinnedPID!==undefined){
   if(typeof pinnedPID!=='string'||!/^[1-9]\d{0,8}$/.test(pinnedPID))fail('invalidInput')
   args.push(pinnedPID)
  }
  let stage=await invoke('/usr/bin/osascript',args,prompt,15000)
  // A missing button is the only handoff. Never retry a click or uncertain receipt.
  const target=/^return:([1-9]\d{0,8})$/.exec(stage)
  if(target&&pinnedPID&&pinnedPID!==target[1])fail('lostFocus')
  if(target)stage=await invoke(helper,[target[1]],prompt,8000)
  if(stage!=='sent')fail(stage)
  return target?'return':'button'
 }
}
export const dispatchSkydive=createSkydiveDispatcher()

const clean=(v,max)=>{
 if(typeof v!=='string'||!v.trim()||v.length>max)throw Error('内容为空或过长')
 return v.trim()
}
const minute=60000
const grace=60*minute
export function createTasks({db,save,notify,device,snapshot=projectSnapshot,dispatch,input,now=Date.now,isBusy=()=>false,
                             receiptTargets=false,isSuspended=()=>false}){
 let running
 const tasks=db.tasks
 const find=id=>tasks.find(t=>t.id===id)
 const unsaved=new WeakMap()
 function persist(undo){
  try{save()}catch(error){undo();throw error}
 }
 function commit(t,patch){
  const before={...t}
  Object.assign(t,patch)
  persist(()=>{
   for(const key of Object.keys(patch))if(!Object.hasOwn(before,key))delete t[key]
   Object.assign(t,before)
  })
  unsaved.delete(t)
 }
 const finish=(t,text)=>{
  const changed=t.last!==text
  t.last=text
  t.history=[{at:now(),text},...t.history].slice(0,12)
  t.status='已完成本次检查'
  if(changed&&t.target)notify(t.target,t.name+' · '+text,t.id)
 }
 function pause(t,reason){
  t.enabled=false;t.status=reason;delete t.pending
 }
 function disableFor(id){
  for(const t of tasks)if(t.target===id)pause(t,'设备已移除')
 }
 const occupied=except=>tasks.some(t=>t!==except&&t.mode==='skydive'&&t.enabled)
 const history=(t,text)=>[{at:now(),text},...t.history].slice(0,12)
 const after=t=>schedules.includes(t.schedule)?taskPlan(t,now()).next:now()+t.minutes*minute
 function promptChange(t,action,result,round,confirmed){
  if(action==='read'&&t.unread)return commit(t,{unread:false})
  if(action==='cancel'&&t.enabled)return commit(t,{status:'已取消后续调度',enabled:false,pending:null,closed:true})
  if(action==='pause'&&t.enabled&&!t.pending&&!t.sending&&t.schedule!=='once')
   return commit(t,{status:'已暂停',enabled:false})
  if(action==='resume'&&!t.enabled&&!t.closed&&t.schedule!=='once'&&t.submitted<t.limit&&(!t.target||device(t.target))){
   if(!dispatch)throw Error('请先在 Mac 的 Chrome 任务中心启用本次文字调度')
   if(occupied(t))throw Error('请先暂停其他 Skydive 任务')
   if(schedules.includes(t.schedule)&&confirmed!==true)throw Error('请确认恢复该任务')
   return commit(t,{status:'等待提交',enabled:true,next:after(t),retryAt:null,unread:false})
  }
  if(action==='result'&&t.enabled&&t.pending&&round===t.submitted&&now()<t.pending&&(!t.target||device(t.target))){
   const feedback=clean(result,309)
   if(!t.marker||!feedback.startsWith(t.marker+' '))throw Error('请在结果前填写本轮回填码和一个空格')
   const value=clean(feedback.slice(9),300)
   const first=t.last===undefined,changed=!first&&t.last!==value
   const status=first?'已建立基线':changed?'结果有变化':'结果无变化'
   const done=t.submitted>=t.limit
   commit(t,{last:value,pending:null,enabled:!done,closed:done,unread:changed||t.unread,
    ...(receiptTargets&&changed&&t.target?{noticeRound:round}:{}),
    next:done?t.next:after(t),status:status+(done?' · 已结束':''),
    history:history(t,'第 '+round+' 次 · '+status+' · '+value)})
   // Native receipts are enqueued in the same transaction as this commit.
   if(changed&&t.target&&!receiptTargets)notify(t.target,t.name+' · '+value,t.id)
   return
  }
  throw Error('请核对本轮结果、调度开关、任务状态或设备')
 }
 function change({action,taskId,name,prompt,minutes,hours,mode,target,result,schedule='interval',limit,confirmed,round,cron,at,activate}){
  if(action==='create'){
   if(tasks.length>=30)throw Error('最多保存 30 项任务，请先清理旧记录')
   if(schedules.includes(schedule)){
    if(mode!=='skydive'||target&&(!receiptTargets||!device(target))||hours!=null||typeof activate!=='boolean'||confirmed!==true)
     throw Error('请确认计划与 Skydive 提示词')
    if(!Number.isInteger(limit)||limit<1||limit>100)throw Error('循环次数需为 1 至 100 的整数')
    if(schedule==='timed'&&limit!==1)throw Error('定时任务只执行一次')
    if(activate&&!dispatch)throw Error('文字调度未启用，请保存为暂停任务')
    if(activate&&occupied())throw Error('已有启用任务，请保存为暂停任务')
    if(name!==undefined&&(typeof name!=='string'||name.length>60))throw Error('任务名称最多 60 字')
    clean(prompt,1800)
    if(prompt.includes('\0'))throw Error('提示词包含非法字符')
    const created=now(),{next,...fields}=taskPlan({schedule,cron,at,minutes},created)
    tasks.push({id:randomUUID(),mode,schedule,limit,submitted:0,name:name?.trim()||'',prompt,...fields,
     created,next:activate?next:null,target:target||null,status:activate?'等待提交':'已暂停',enabled:activate,unread:false,history:[]})
    persist(()=>tasks.pop())
    return
   }
   if(!Number.isInteger(minutes)||minutes<1||minutes>1440)throw Error('请输入 1 至 1440 的整数分钟')
   if(mode==='skydive'){
    if(!dispatch||confirmed!==true)throw Error('请先启用文字调度并确认提示词与执行次数')
    if(occupied())throw Error('请先暂停其他 Skydive 任务')
    if(!['once','interval','monitor'].includes(schedule)||!Number.isInteger(limit)||limit<1||limit>100||
       schedule==='once'&&limit!==1||schedule==='monitor'&&limit<2||hours!=null||
       target&&(schedule!=='monitor'||!device(target)))throw Error('请检查执行次数、触发方式和通知目标')
    clean(prompt,1800)
    if(prompt.includes('\0'))throw Error('提示词包含非法字符')
    const created=now()
    tasks.push({id:randomUUID(),mode,schedule,limit,submitted:0,name:clean(name,60),prompt,minutes,
     created,next:created+minutes*minute,target:target||null,status:'等待提交',enabled:true,unread:false,history:[]})
    persist(()=>tasks.pop())
    return
   }
   if(schedule==='once'){
    if(!['reminder','project'].includes(mode)||target||hours!=null)throw Error('单次任务仅支持本机提醒或本机 Git 摘要')
    const created=now(),next=created+minutes*minute
    tasks.push({id:randomUUID(),name:clean(name,60),prompt:clean(prompt,1800),minutes,mode,schedule,
     target:null,created,next,expires:next+grace,enabled:true,status:'等待触发',history:[]})
    persist(()=>tasks.pop())
    return
   }
   if(schedule!=='interval'||mode!=='project'||
      !Number.isInteger(hours)||hours<1||hours>720||target&&!device(target))throw Error('请检查任务参数或设备')
   if(minutes>=hours*60)throw Error('检查间隔需短于有效期')
   tasks.push({id:randomUUID(),name:clean(name,60),prompt:clean(prompt,1800),minutes,mode,schedule,target:target||null,
    enabled:true,next:now(),expires:now()+hours*3600000,status:'等待首次检查',history:[]})
  }else{
   const t=find(taskId)
   if(!t||running===taskId)throw Error('任务不存在或正在执行')
   if(action==='delete'){
    const index=tasks.indexOf(t)
    tasks.splice(index,1)
    return persist(()=>tasks.splice(index,0,t))
   }
   if(t.mode==='skydive'&&t.limit)return promptChange(t,action,result,round,confirmed)
   if(t.schedule==='once'){
    if(action==='cancel'&&t.enabled)return commit(t,{enabled:false,closed:true,status:'已取消'})
    if(action==='read'&&t.unread)return commit(t,{unread:false})
    throw Error('单次任务不能提前执行或重新启用')
   }
   if(action==='pause')pause(t,'已暂停')
   else if(action==='resume'&&now()<t.expires&&(!t.target||device(t.target))&&
     (t.mode!=='skydive'||dispatch&&!occupied(t))){
    t.enabled=true;t.next=now()+(t.mode==='project'?0:t.minutes*60000);t.status='等待检查'
   }else if(action==='run'&&t.enabled&&!t.pending)t.next=now()
   else if(action==='result'&&t.enabled&&t.pending&&now()<t.expires){
    const value=clean(result,300)
    delete t.pending
    t.next=now()+t.minutes*60000
    finish(t,value)
   }else throw Error('任务状态、设备或有效期不允许此操作')
  }
  save()
 }
 function stopPrompt(t,status){
  commit(t,{enabled:false,closed:true,unread:true,sending:false,pending:null,retryAt:null,status,history:history(t,status)})
 }
 // Only the latest local failure with a retained original is eligible. Imported
 // records, monitor prompts and interrupted attempts cannot establish ownership.
 function previousDraft(t){
  if(t.imported||t.submitted||!schedules.includes(t.schedule))return
  const prior=tasks.filter(x=>x!==t&&x.mode==='skydive'&&!x.imported&&x.history?.length)
   .sort((a,b)=>b.history[0].at-a.history[0].at)
  const last=prior[0],entry=last?.history[0]
  if(!last||!last.closed||last.enabled||last.revoked||last.sending||last.archiveUsed||
     !schedules.includes(last.schedule)||last.prompt===t.prompt||!last.prompt?.trim()||
     !Number.isSafeInteger(entry.at)||entry.at>=t.created||entry.at<=now()-24*60*minute||
     prior[1]?.history[0].at===entry.at||entry.text!==last.status)return
  if(['returnUnknown','returnDraft','returnDenied','disabledButton','draft',...draftReasons.keys()].some(stage=>last.status===failure(stage)))return last
 }
 function defer(t,reason){
  // Keep the original deadline. A busy editor must not extend the grace period.
  commit(t,{sending:false,retryAt:Math.min(now()+15000,t.next+grace),
   status:reason+' · 等待空闲后自动提交'})
 }
 async function inputReady(t){
  const prior=previousDraft(t)
  let stage=await input.check(prior?.prompt)
  const match=/^matched:([1-9]\d{0,8})$/.exec(stage)
  if(prior&&(stage==='occupiedDraft'||stage==='ready'))commit(prior,{archiveUsed:true})
  if(match&&prior){
   if(now()>=t.next+grace||!t.enabled||!dispatch||isBusy()||isSuspended(t)||t.target&&!device(t.target))return false
   // Consume the one-use guard durably BEFORE touching the editor. Nothing
   // from the old task goes through dispatch, even if the process crashes.
   commit(prior,{archiveUsed:true})
   const result=await input.archive(prior.prompt,match[1])
   if(result==='archived'){
    commit(prior,{history:history(prior,'已从输入框移出上轮草稿，原文保留在本任务，未重发')})
    return {pid:match[1]}
   }
   // No archive write was attempted in these transient states.
   if(['voiceBusy','generating','editorDisabled','noWindow','notRunning'].includes(result))
    commit(prior,{archiveUsed:false})
   stage=result==='ready'?'occupiedDraft':result
  }
  if(stage==='ready')return {}
  if(beforeWriteWait(stage)){
   defer(t,beforeWriteWait(stage))
  }else stopPrompt(t,failure(stage,true)+' · 未提交')
  return false
 }
 async function submitPrompt(t,pinnedPID){
  const monitor=t.schedule==='monitor'
  const round=t.submitted+1
  const marker=monitor?randomUUID().slice(0,8):undefined
  const prompt=monitor?t.prompt+'\n\n监测结果回填：请打开 VideoCallYourPC 悬浮球的「定时任务」，只在回填码为 '+marker+
   ' 的卡片填写「'+marker+' 结果正文」（码后加一个半角空格，正文最多 300 字），点击「提交结果」。找不到对应卡片就停止。无变化时保持正文相同，不附时间或轮次。':t.prompt
  // A crash or lost response after this write leaves an uncertain attempt.
  // Never replay it, even if the process restarts before saving the receipt.
  commit(t,{sending:true,retryAt:null,status:'正在提交第 '+round+' 次'})
  let route
  try{
   route=await dispatch(prompt,pinnedPID)
  }catch(error){
   // Only explicit pre-write responses from the script can return to waiting.
   if(input&&beforeWriteWait(error?.stage))return defer(t,beforeWriteWait(error.stage))
   stopPrompt(t,failure(error?.stage))
   return
  }
  if(!t.enabled||t.target&&!device(t.target)){
   commit(t,{submitted:round,enabled:false,sending:false,closed:true,status:'已提交 · 设备失效，停止后续调度'})
   return
  }
  const done=!monitor&&round===t.limit
  const via=route==='return'?'（定向回车）':route==='button'?'（发送按钮）':''
  const status=monitor?'等待第 '+round+' 次结果':'第 '+round+' 次已提交'+via+' · 执行结果未确认'
  commit(t,{submitted:round,marker,sending:false,enabled:!done,closed:done,
   ...(receiptTargets&&!monitor&&t.target?{noticeRound:round}:{}),
   next:done||monitor?t.next:after(t),pending:monitor?now()+Math.max(10,t.minutes)*minute:null,
   status,history:monitor?t.history:history(t,status)})
 }
 async function fireOnce(t){
  // No outgoing effects. The result and terminal state share one desk.json write.
  const at=now()
  const result=(status,text)=>({status,history:[{at,text}],enabled:false,closed:true,unread:true})
  if(at>=t.expires){
   return result('已错过 · 未执行','达到 1 小时补跑上限，未执行')
  }
  try{
   let text
   if(t.mode==='reminder')text=t.prompt
   else if(t.mode==='project')text=(await snapshot(receiptTargets?t.project:undefined)).text
   else throw Error()
   return result(at-t.next>=minute?'已补触发':'已触发',text)
  }catch{
   return result('触发失败','未能读取本项目 Git 摘要，未自动重试')
  }
 }
 async function tick(){
  if(running)return
  for(const t of [...tasks].sort((a,b)=>a.next-b.next)){
   if(!tasks.includes(t)||!t.enabled||isSuspended(t))continue
   if(t.mode==='skydive'&&t.limit){
    if(t.sending){stopPrompt(t,'上次提交状态不明，已停止以免重复');continue}
    if(t.target&&!device(t.target)){stopPrompt(t,'设备已到期');continue}
    if(t.pending){
     if(now()>=t.pending)stopPrompt(t,'未按时回填，已停止以免重复提交')
     continue
    }
    if(now()<t.next)continue
    if(now()>=t.next+grace){stopPrompt(t,'超过一小时，已停止，未补发');continue}
    if(!dispatch||t.retryAt>now())continue
    if(isBusy()){
     if(input)defer(t,'Skydive 正在使用语音')
     continue
    }
    running=t.id
    try{
     let ready
     if(input){
      ready=await inputReady(t)
      if(!ready)continue
      if(!t.enabled||!dispatch||isBusy()||isSuspended(t)||t.target&&!device(t.target))continue
      if(now()>=t.next+grace){stopPrompt(t,'超过一小时，已停止，未补发');continue}
     }
     await submitPrompt(t,ready?.pid)
    }finally{running=undefined}
    continue
   }
   if(t.schedule==='once'){
    if(now()<t.next)continue
    running=t.id
    try{
     // Retry only the write on failure, not the Git read.
     if(!unsaved.has(t))unsaved.set(t,await fireOnce(t))
     commit(t,unsaved.get(t))
    }finally{running=undefined}
    continue
   }
   if(now()>=t.expires||t.target&&!device(t.target)){
    pause(t,'任务或设备已到期');save();continue
   }
   if(t.pending){
    if(now()>=t.pending){pause(t,'未收到结果，已暂停以免重复提交');save()}
    continue
   }
   if(now()<t.next||t.mode==='skydive'&&(!dispatch||isBusy()))continue
   running=t.id
   t.next=now()+t.minutes*60000
   try{
    if(t.mode==='project'){
     const {key,text}=await snapshot(receiptTargets?t.project:undefined)
     if(!t.enabled||now()>=t.expires)continue
     const changed=t.key&&key!==t.key
     t.status=changed?'检测到项目变更':t.key?'无新变更':'已建立基线'
     t.key=key;t.last=text
     t.history=[{at:now(),text:t.status+' · '+text},...t.history].slice(0,12)
     if(changed&&t.target)notify(t.target,t.name+' · '+text,t.id)
    }else{
     if(!dispatch)throw Error()
     t.pending=now()+Math.max(10,t.minutes)*60000
     t.status='等待 Skydive 回填结果'
     save() // Crash after dispatch must never cause a duplicate submission.
     await dispatch(t.prompt+'\n完成后请在 VideoCallYourPC 的任务中心展开「'+t.name+'」，在等待结果处填写简短结果并点击提交结果。无变化时重复上次结果。')
    }
   }catch{
    pause(t,'执行失败，已暂停，请检查本机环境和授权')
    if(t.target&&device(t.target))notify(t.target,t.name+' · 检查失败，已暂停',t.id)
   }finally{running=undefined;save()}
   break
  }
 }
 return {change,tick,disableFor,list:()=>tasks,get canDispatch(){return !!dispatch},
  get submitting(){return !!running&&find(running)?.mode==='skydive'},
  setDispatch(fn){
   if(running&&find(running)?.mode==='skydive')throw Error('正在提交，请稍后重试')
   dispatch=fn
  }}
}
