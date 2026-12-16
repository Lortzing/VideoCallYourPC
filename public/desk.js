import {toolbox} from './tools.js'
import {boardViewer} from './board.js'
const $=id=>document.getElementById(id)
const show=(id,on=true)=>$(id).hidden=!on
const text=(id,value)=>$(id).textContent=value
const date=value=>new Date(value).toLocaleString('zh-CN',{hour12:false})
function element(tag,content){
 const e=document.createElement(tag)
 e.textContent=content
 return e
}
function button(title,fn,style='soft'){
 const e=element('button',title)
 e.className=style
 e.onclick=fn
 return e
}
function entry(title,description){
 const e=element('div')
 e.className='entry'
 e.append(element('b',title),element('p',description))
 return e
}

export function hostDesk(api,arm,canArm,hangup,native=false){
 let deviceJSON,taskJSON,working=false,watchOnce=false
 const tools=toolbox(api,hangup,native)
 show('workspace')
 const form=$('createTask')
 const {cron,minutes,at,limit,prompt}=form.elements
 const fields={period:minutes,timed:at,cron}
 const tabs=$('scheduleTabs').querySelectorAll('button')
 let schedule='period'
 const count=()=>schedule==='timed'?1:limit.valueAsNumber
 const rule=()=>({schedule,[fields[schedule].name]:schedule==='period'?minutes.valueAsNumber:fields[schedule].value})
 const describe=t=>({period:'每 '+t.minutes+' 分钟',timed:t.at?.replace('T',' '),cron:t.cron,
  once:'仅一次',interval:'周期执行',monitor:'变化监测'})[t.schedule]
 let dispatch,activeSky,online=false,preview,previewTimer,revision=0,requestNumber=0
 const labelFor=t=>t.name||'未命名任务'
 const canStart=()=>dispatch&&!activeSky
 function configure(){
  const savePaused=!canStart()
  text('dispatchState',!online?'任务服务未连接':dispatch?'Skydive 文字调度已启用':'Skydive 文字调度未启用')
  text('modeHint',!online?'无法连接本机服务，暂时不能保存。请保留当前输入并检查主应用。':
   !dispatch?'可以保存为暂停任务。在 Mac Chrome 任务中心点「本次启用」，再恢复任务。':
   activeSky?'已有 Skydive 任务运行中。新任务将暂停保存，可在前一项结束后恢复。':
   '到点会将 Skydive 切到前台并提交原文，可能操作电脑或消耗额度。')
  text('createSubmit',online&&savePaused?'确认并创建（暂停）':'确认并创建')
  $('createSubmit').disabled=!online||!preview||(!limit.disabled&&!limit.validity.valid)
  $('dispatchSwitch').disabled=!online
 }
 function displayPlan(){
  if(!preview)return
  const next=schedule==='period'?(canStart()?'创建':'恢复')+'后 '+preview.minutes+' 分钟首次执行':
   (canStart()?'下次 ':'按当前规则，下一次为 ')+date(preview.next)
  text('plan',(limit.disabled||limit.validity.valid)?next+' · 共 '+count()+' 次':'请输入 1 至 100 的整数次数')
 }
 async function plan(){
  const current=++revision,params=rule()
  try{
   const data=await api('desk',{action:'preview-plan',...params})
   if(current!==revision)return
   preview=data.next?{...data,key:JSON.stringify(params)}:null
   if(preview)displayPlan()
   else text('plan',data.error||'请重新启动新版服务')
   $('plan').classList.toggle('invalid',!preview)
   fields[schedule].setAttribute('aria-invalid',String(!preview))
  }catch{
   if(current!==revision)return
   preview=null;online=false;text('plan','暂时无法预览时间')
  }
  configure()
 }
 function requestPlan(delay=0){
  revision++;preview=null;configure()
  text('plan','正在检查时间…')
  clearTimeout(previewTimer)
  previewTimer=setTimeout(plan,delay)
 }
 function selectSchedule(value){
  schedule=value
  for(const tab of tabs)tab.setAttribute('aria-pressed',String(tab.dataset.schedule===value))
  for(const [key,field] of Object.entries(fields)){
   field.disabled=key!==value
   field.parentElement.hidden=field.disabled
  }
  limit.disabled=value==='timed'
  limit.parentElement.hidden=limit.disabled
  show('advancedSchedule',value==='cron')
  requestPlan()
 }
 for(const tab of tabs)tab.onclick=()=>selectSchedule(tab.dataset.schedule)
 for(const field of Object.values(fields))field.oninput=()=>requestPlan(180)
 limit.oninput=()=>{displayPlan();configure()}
 for(const example of $('cronExamples').querySelectorAll('button'))example.onclick=()=>{
  cron.value=example.dataset.cron
  requestPlan()
 }
 function resetForm(){form.reset();selectSchedule('period')}
 $('inspectSky').onclick=()=>{
  if(!confirm('只读检查 Skydive 输入框，不输入或发送内容。macOS 可能提示自动化或辅助功能授权，请自行决定。'))return
  text('inspection','正在检查…')
  show('inspection')
  update({action:'inspect-skydive',confirmed:true})
 }
 $('dispatchSwitch').onclick=()=>{
  const extra=activeSky?'已有启用任务「'+labelFor(activeSky)+'」，可能立即提交。\n'+activeSky.prompt:''
  const message=dispatch?'关闭本次文字调度？不会撤回已提交的指令。':
   '仅本次服务运行期间，允许本机任务中心及悬浮球按计划将 Skydive 切到前台，输入文字并通过发送按钮或定向回车提交。可能操作电脑或消耗额度，需要已有的自动化与辅助功能权限。\n'+extra
  if(confirm(message))update({action:'dispatch',enable:!dispatch,confirmed:true,active:activeSky?.id||null})
 }
 configure()
 function render(data){
  if(!native){
   $('orb').title=data.floating?'控制台工具 · 点击展开':'通话悬浮球 · 点击展开，拖动移位'
   $('orb').classList.toggle('companion',data.floating)
   $('orb').setAttribute('aria-label',data.floating?'控制台工具':'通话悬浮球')
  }
  const reconnected=!online
  online=true
  if(reconnected&&$('deskStatus').textContent==='任务服务未连接')text('deskStatus','')
  activeSky=data.tasks.find(t=>t.mode==='skydive'&&t.enabled)
  if(dispatch!==data.dispatch){
   dispatch=data.dispatch
   text('dispatchSwitch',dispatch?'关闭调度':'本次启用')
   show('dispatchSwitch',!native)
   show('inspectSky',!native&&dispatch)
   show('inspection',false)
   taskJSON=undefined
  }
  configure()
  if(reconnected)plan()
  else displayPlan()
  const devices=JSON.stringify([data.devices,canArm()])
  if(devices!==deviceJSON){
   deviceJSON=devices
   const count=data.devices.filter(d=>d.mode).length
   text('deviceCount',data.devices.length+' 台'+(count?' · '+count+' 台自动接听':''))
   $('deviceList').replaceChildren()
   $('targets').replaceChildren()
   if(!data.devices.length)text('deviceList','暂无设备。请在手机拨号前勾选记住手机，并在 Mac 接听时确认。')
   show('window',!!data.devices.length&&canArm())
   for(const d of data.devices){
    const title=d.name+' · '+d.id.slice(0,5)
    if(native)continue
    const box=entry(title,'到期时间 '+date(d.expires))
    if(d.mode){
     box.append(element('p','自动接听已开启 · 主屏 + Skydive'+(d.mode==='voice'?' 语音':'（仅打开）')),
      button('关闭自动接听',()=>update({action:'direct',device:d.id,mode:'off'}),'soft danger'))
    }else if(canArm()){
     const enable=mode=>{
      const sink=$('sink').value
      if(mode==='voice'&&!sink)return text('deskStatus','请先点「检测声卡」，选择手机语音的播放设备')
      const extra=mode==='voice'?'启动语音监听，通过「'+$('sink').selectedOptions[0].text+'」播放手机语音，可能被周围的人听到。':'打开 Skydive，不启动语音监听。'
      if(confirm('允许 '+title+' 在设备有效期内自动接听每次免扫码来电？将直接共享整个主显示器并'+extra+'以后无需在 Mac 确认。'))update({action:'direct',device:d.id,mode,sink})
     }
     box.append(button('自动接听 · 主屏 + Skydive',()=>enable('open'),''),
      button('自动接听 · 主屏 + Skydive 语音',()=>enable('voice')))
    }
    box.append(button('发送提醒',()=>update({action:'notify',device:d.id})),
     button('撤销信任',()=>{if(confirm('撤销后会结束该设备的通话并暂停相关任务。'))update({action:'revoke',device:d.id})},'soft danger'))
    $('deviceList').append(box)
    $('targets').append(button('选屏并等待 '+title,()=>arm(d.id,Number($('duration').value)),''))
   }
  }
  const tasks=JSON.stringify(data.tasks)
  const unread=data.tasks.filter(t=>t.unread)
  watchOnce=unread.length>0||data.tasks.some(t=>(t.schedule==='once'||t.limit)&&t.enabled)
  for(const id of ['orb','tasksTab'])$(id).classList.toggle('unread',!!unread.length)
  text('taskCount',data.tasks.filter(t=>t.enabled).length+' 项启用'+(unread.length?' · '+unread.length+' 条未读':''))
  if(tasks===taskJSON)return
  taskJSON=tasks
  const drafts=new Map([...document.querySelectorAll('#taskList textarea,#taskAlerts textarea')].map(e=>[e.id,e.value]))
  $('taskAlerts').replaceChildren()
  $('taskList').replaceChildren()
  for(const t of data.tasks){
   const cmd=(action,extra)=>update({taskId:t.id,action,...extra})
   if(t.mode==='skydive'&&t.limit){
    const label=describe(t)
    const box=entry(labelFor(t),'Skydive · '+label+' · 已提交 '+t.submitted+' / '+t.limit+' 次')
    const timing=t.enabled&&!t.pending&&!t.sending?' · '+(dispatch?'计划 '+date(t.next):'等待开启文字调度'):''
    box.append(element('p',t.status+timing),element('p',t.prompt))
    if(t.enabled&&t.pending){
     const field=element('textarea','')
     field.id='result-'+t.id+'-'+t.submitted
     field.maxLength=309
     field.placeholder=t.marker+' 结果正文'
     field.value=drafts.get(field.id)||''
     box.append(element('p','回填码 '+t.marker+' · 截止 '+date(t.pending)),field,
      button('提交结果',()=>cmd('result',{result:field.value,round:t.submitted}),''))
    }
    if(!t.closed&&!t.sending){
     if(!t.pending&&t.schedule!=='once')box.append(button(t.enabled?'暂停':'恢复',()=>{
      if(t.enabled)return cmd('pause')
      if(!Object.hasOwn(fields,t.schedule))return cmd('resume')
      if(!dispatch||activeSky){
       text('deskStatus',!dispatch?'请在 Mac Chrome 任务中心点「本次启用」后再恢复':'请先暂停其他 Skydive 任务')
       return
      }
      if(confirm('恢复后会按计划将 Skydive 切到前台并提交。\n'+label+' · 剩余 '+(t.limit-t.submitted)+' 次\n\n'+t.prompt))cmd('resume',{confirmed:true})
     }))
     if(t.enabled)box.append(button('取消任务',()=>cmd('cancel')))
    }
    if(t.unread)box.append(button('标为已读',()=>cmd('read'),''))
    box.append(button('删除',()=>{if(confirm('删除计划及记录？已提交的指令不会撤回。'))cmd('delete')},'soft danger'))
    if(t.history.length){
     const log=element('details','')
     log.append(element('summary','最近记录 · '+t.history[0].text))
     for(const h of t.history)log.append(element('p',date(h.at)+' · '+h.text))
     box.append(log)
    }
    $(t.pending||t.unread?'taskAlerts':'taskList').append(box)
    continue
   }
   if(t.schedule==='once'){
    const kind=t.mode==='project'?'Git 摘要':'文字提醒'
    const box=entry(t.name,t.status+' · 单次'+kind+' · 计划 '+date(t.next))
    const result=t.history[0]
    if(!result||t.mode==='project'||t.status==='已错过 · 未执行')box.append(element('p',t.prompt))
    if(result)box.append(element('p',date(result.at)+' · '+result.text))
    if(t.enabled)box.append(button('取消单次任务',()=>cmd('cancel')))
    if(t.unread)box.append(button('标为已读',()=>cmd('read'),''))
    box.append(button('删除',()=>{if(confirm('删除任务和本机结果记录？'))cmd('delete')},'soft danger'))
    $(t.unread?'taskAlerts':'taskList').append(box)
    continue
   }
   const box=entry(t.name,t.status+' · 每 '+t.minutes+' 分钟 · '+(t.mode==='project'?'Git':'Skydive'))
   box.append(element('p',t.prompt),element('p',(t.enabled&&!t.pending?'下次 '+date(t.next)+' · ':'')+'到期 '+date(t.expires)))
   if(t.pending){
    const textarea=element('textarea','')
    textarea.id='result-'+t.id;textarea.maxLength=300;textarea.placeholder='填写本次任务结果'
    textarea.value=drafts.get(textarea.id)||''
    box.append(textarea,button('提交结果',()=>cmd('result',{result:textarea.value}),''))
   }else if(t.enabled)box.append(button('立即检查',()=>cmd('run')))
   box.append(button(t.enabled?'暂停':'恢复',()=>cmd(t.enabled?'pause':'resume')),
    button('删除',()=>{if(confirm('删除任务和本机结果记录？'))cmd('delete')},'soft danger'))
   if(t.history.length){
    const history=element('details','')
    history.append(element('summary','最近结果 · '+t.history[0].text))
    for(const h of t.history)history.append(element('p',date(h.at)+' · '+h.text))
    box.append(history)
   }
   $('taskList').append(box)
  }
 }
 async function update(data={}){
  if(working&&(!data.action||working==='action')){
   if(data.action)text(data.action==='inspect-skydive'?'inspection':'deskStatus','正在更新，请稍后重试')
   return
  }
  // A click supersedes an in-flight status poll. Never drop it or let the older
  // read replace the response to the action.
  const request=++requestNumber
  working=data.action?'action':'poll'
  try{
   const response=await api('desk',data)
   if(request!==requestNumber)return
   if(response.error){text(data.action==='inspect-skydive'?'inspection':'deskStatus',response.error);return}
   render(response)
   if(response.inspection){text('inspection',response.inspection);return}
   if(data.action)text('deskStatus',data.action==='request-display'?'主屏录制已授权':data.action==='notify'?'已放入手机收件箱':'已更新')
   if(data.action==='create'){
    text('deskStatus',data.activate?'已创建，等待按计划提交':'已保存为暂停任务，恢复后才会执行')
    resetForm()
   }
  }catch(e){
   if(request!==requestNumber)return
   online=false;configure()
   text(data.action==='inspect-skydive'?'inspection':'deskStatus',data.action?'请求未确认，请核对任务列表后再操作。':'任务服务未连接')
  }
  finally{if(request===requestNumber)working=false}
 }
 $('displayAccess').onclick=()=>update({action:'request-display'})
 form.onsubmit=e=>{
  e.preventDefault()
  if(!online)return
  const params=rule()
  if(!preview||preview.key!==JSON.stringify(params)){requestPlan();return}
  const activate=canStart()
  const note=activate?'将按计划把 Skydive 切到前台并提交，可能操作电脑或消耗额度。':'将保存为暂停任务，恢复前不会执行。'
  if(!confirm(note+'\n'+describe(params)+' · 共 '+count()+' 次\n\n'+prompt.value))return
  update({action:'create',mode:'skydive',...params,limit:count(),
   prompt:prompt.value,name:form.elements.name.value,activate,confirmed:true})
 }
 setInterval(()=>{
  if(preview&&preview.next<=Date.now())requestPlan()
  if(watchOnce||$('tasks').open||$('trusted').open)update()
 },5000)
 for(const id of ['tasks','trusted'])$(id).ontoggle=()=>{plan();update()}
 Object.assign(update,tools)
 update()
 return update
}

export function phoneDesk(api){
 const board=boardViewer()
 let context,latest,ack=0,previous,active=true,talking=false,replayTimer,paused=false
 const deferred=[],tones=new Set()
 function unlock(){
  try{context??=new AudioContext();context.resume().catch(()=>{})}catch{}
 }
 function play(item){
  if(!active)return
  if(talking){if(deferred.length<8)deferred.push(item);return}
  if(item.kind==='board')return board.receive(item.drawing)
  latest=item;show('received')
  const title=item.kind==='ring'?'Mac 正在提醒你':item.text
  text('replyText',title)
  const blocked=()=>{if(latest===item)text('replyText',title+'（请点重新播放）')}
  try{
   if(item.kind==='ring'){
    if(context?.state!=='running')return blocked()
    for(const [i,hz] of [784,1046].entries()){
     const o=context.createOscillator(),g=context.createGain(),t=context.currentTime+i*0.2
     tones.add(o);o.onended=()=>tones.delete(o)
     o.frequency.value=hz;g.gain.setValueAtTime(0.12,t);g.gain.exponentialRampToValueAtTime(0.001,t+0.35)
     o.connect(g).connect(context.destination);o.start(t);o.stop(t+0.36)
    }
   }else{
    const utterance=new SpeechSynthesisUtterance(item.text)
    utterance.lang='zh-CN';utterance.onerror=blocked
    speechSynthesis.speak(utterance)
   }
  }catch{blocked()}
 }
 $('replay').onclick=()=>{unlock();if(latest)replayTimer=setTimeout(()=>play(latest),80)}
 $('redial').onclick=()=>location.reload()
 $('forget').onclick=async()=>{
  if(!confirm('忘记此设备并暂停关联的任务？'))return
  try{await api('forget');location.reload()}catch{text('identity','操作失败，请稍后重试')}
 }
 async function refresh(){
  const d=await api('me')
  show('saved',d.trusted)
  if(!d.trusted)return false
  const last=d.inbox.at(-1)
  text('identity',d.name+(d.mode?' · 自动接听已开启':'')+' · 收件箱 '+d.inbox.length+' · '+date(d.expires)+' 到期')
  if(last&&previous!==last.id){
   $('inbox').replaceChildren(...d.inbox.reverse().map(m=>element('p',date(m.at)+'\n'+m.text)))
   if(previous!==undefined){
    $('mail').open=true
    if(context?.state==='running')play({kind:'ring'})
   }
  }
  previous=last?.id||''
  return true
 }
 const timer=setInterval(()=>{if(active&&!document.hidden)refresh().catch(()=>{})},6000)
 function silence(){
  board.clear()
  clearTimeout(replayTimer)
  for(const tone of tones)tone.stop()
  tones.clear()
  deferred.length=0
  if(window.speechSynthesis){
   speechSynthesis.cancel()
   if(paused)speechSynthesis.resume()
  }
  paused=false
 }
 function talk(on){
  if(on===talking)return
  talking=on
  if(on){
   for(const tone of tones)tone.stop()
   if(window.speechSynthesis?.speaking){speechSynthesis.pause();paused=true}
  }else{
   if(paused){speechSynthesis.resume();paused=false}
   deferred.splice(0).forEach(play)
  }
 }
 return {refresh,unlock,talk,get ack(){return ack},
  receive(items=[]){
   for(const item of items)if(item.seq>ack){
    if(talking&&deferred.length>=8)break
    play(item);ack=item.seq
   }
  },
  end(){
   silence()
   show('received',false)
   refresh().then(ok=>show('redial',ok)).catch(()=>{})
  },
  dispose(){active=false;silence();clearInterval(timer);context?.close().catch(()=>{})}
 }
}
