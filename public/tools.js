import {editor} from './board.js'
const $=id=>document.getElementById(id)
const clamp=(n,min,max)=>Math.max(min,Math.min(n,max))
const tabs=['voice','board','tasks']
export function toolbox(api,hangup,native){
 const orb=$('orb'),panel=$('toolbox'),tasks=$('tasks'),status=$('deskStatus')
 const words=$('words'),receipt=$('delivery'),place=$('workspace')
 let current,ready=false,waiting,selected,drag,skip=false,position,submitted=false
 const reset=editor(send)
 function select(tab){
  if(selected==='tasks'&&tab!=='tasks'){
   tasks.open=false
   place.append(tasks,status)
  }
  if(tab==='tasks'){
   $('taskBox').append(status,tasks)
   tasks.open=true
  }
  selected=tab
  for(const name of tabs){
   $(name+'Tab').setAttribute('aria-expanded',String(tab===name))
   $(name==='tasks'?'taskBox':name+'Box').hidden=tab!==name
  }
  $('toolEmpty').hidden=!!tab
  panel.querySelector('.toolBody').scrollTop=0
  if(tab==='voice')words.focus()
  layout()
 }
 for(const tab of tabs)$(tab+'Tab').onclick=()=>select(tab)
 function layout(){
  if(native){
   window.webkit?.messageHandlers?.size?.postMessage(selected||'idle')
   return
  }
  if(position){
   position.x=clamp(position.x,6,innerWidth-70);position.y=clamp(position.y,6,innerHeight-70)
   Object.assign(orb.style,{left:position.x+'px',top:position.y+'px'})
  }
  if(panel.hidden)return
  const {x,y}=position||{x:innerWidth-88,y:innerHeight-90}
  panel.style.left=clamp(x+64-panel.offsetWidth,10,innerWidth-panel.offsetWidth-10)+'px'
  panel.style.bottom=clamp(innerHeight-y-64,10,innerHeight-panel.offsetHeight-10)+'px'
 }
 function fold(){
  if(selected==='tasks')select()
  if(native){window.webkit?.messageHandlers?.fold?.postMessage('fold');return}
  panel.hidden=true;orb.hidden=false;orb.setAttribute('aria-expanded','false')
  orb.focus({preventScroll:true})
 }
 $('fold').onclick=fold
 document.addEventListener('keydown',e=>{if(e.key==='Escape'&&!panel.hidden)fold()})
 if(native){panel.hidden=false;layout()}
 else{
  orb.hidden=false
  orb.onpointerdown=e=>{
   if(e.button!==0||!e.isPrimary)return
   const r=orb.getBoundingClientRect()
   skip=false;drag={x:e.clientX,y:e.clientY,left:r.left,top:r.top,id:e.pointerId}
   orb.setPointerCapture(e.pointerId)
  }
  orb.onpointermove=e=>{
   if(drag?.id!==e.pointerId)return
   const dx=e.clientX-drag.x,dy=e.clientY-drag.y
   if(!skip&&Math.hypot(dx,dy)<5)return
   skip=true;position={x:drag.left+dx,y:drag.top+dy};layout()
  }
  orb.onlostpointercapture=orb.onpointercancel=()=>drag=null
  orb.onclick=e=>{
   if(skip&&e.detail){skip=false;return}
   panel.hidden=false;orb.hidden=true;orb.setAttribute('aria-expanded','true')
   layout();$('fold').focus({preventScroll:true})
  }
  new ResizeObserver(layout).observe(panel)
  window.addEventListener('resize',layout)
 }
 function count(){
  $('wordCount').textContent=words.value.length+' / 300'
  $('speak').disabled=!words.value.trim()||submitted||!ready
 }
 words.oninput=count
 async function send(kind,data={}){
  if(!ready||submitted){receipt.textContent=ready?'上一条回复正在发送，请稍后重试':'请等待接通';return}
  const scope=current
  submitted=true;waiting=undefined;count()
  receipt.textContent='正在发送…'
  try{
   const {seq}=await api('reply',{kind,...data})
   if(scope!==current)return
   waiting=seq
   if(kind==='voice'&&words.value.trim()===data.text)words.value=''
   receipt.textContent='已发送，等待手机接收'
  }catch{
   if(scope===current)receipt.textContent='未发送，请检查通话或稍后重试'
  }finally{
   if(scope===current){submitted=false;count()}
  }
 }
 $('ring').onclick=()=>send('ring')
 $('speak').onclick=()=>send('voice',{text:words.value.trim()})
 $('toolEnd').onclick=async()=>{
  if(!current)return
  try{await hangup()}catch{receipt.textContent='挂断未确认，请检查 Mac 控制台'}
 }
 function call(id,available){
  if(current!==id){
   current=id;waiting=undefined;submitted=false;receipt.textContent=''
   words.value='';reset()
   select()
   tasks.open=false
   if(!id&&!native&&!panel.hidden)fold()
  }
  ready=!!available
  for(const key of ['voiceTab','boardTab','ring'])$(key).disabled=!ready
  $('toolEnd').disabled=!id
  $('toolState').textContent=ready?'通话中':id?'正在接通':'待机'
  for(const el of [orb,$('toolState')])el.classList.toggle('live',ready)
  count()
 }
 call(null,false)
 return {call,confirm(seq){
  if(waiting&&seq>=waiting){receipt.textContent='手机已收到，请在手机确认播放或查看';waiting=undefined}
 }}
}
