import {render,hitTest,validateDrawing,colors,width,height,maxMarks,maxPoints} from './ink.js'
const $=id=>document.getElementById(id)
export function editor(send){
 const canvas=$('paper'),undo=$('undo'),redo=$('redo'),label=$('annotation'),submit=$('sendBoard')
 const past=[],future=[]
 let marks=[]
 let tool='pen',color=colors[0],size=10,active,points=0,version=0,pending=false
 const hint=message=>$('boardHint').textContent=message
 function refresh(){
  points=marks.reduce((count,m)=>count+m.xy.length/2,0)
  render(canvas,active?.kept|| (active?[...marks,active.mark]:marks))
  undo.disabled=!past.length||!!active
  redo.disabled=!future.length||!!active
  $('clearBoard').disabled=!marks.length||!!active
  submit.disabled=!marks.length||!!active||pending
 }
 function commit(next){
  try{if(next.length)validateDrawing(next)}
  catch{hint('画板已满，请先发送或撤销几笔');refresh();return}
  past.push(marks)
  if(past.length>maxMarks)past.shift()
  future.length=0;marks=next
  refresh()
 }
 function erase(x,y){
  const [a,b]=active.mark.xy
  const n=Math.max(1,Math.ceil(Math.hypot(x-a,y-b)/10))
  for(let i=1;i<=n;i++){
   active.kept=active.kept.filter(m=>!active.hit.get(m)(a+(x-a)*i/n,b+(y-b)*i/n))
  }
  active.mark.xy=[x,y]
 }
 function pick(group,initial,change){
  const buttons=[...$(group).querySelectorAll('button')]
  function select(el){
   for(const b of buttons)b.setAttribute('aria-pressed',String(b===el))
   change(el.value)
  }
  for(const b of buttons)b.onclick=()=>select(b)
  select(buttons[initial])
 }
 for(const [i,name] of ['墨黑','松绿','蓝色','红色','橙色'].entries()){
  const b=document.createElement('button')
  b.value=colors[i];b.title=name;b.setAttribute('aria-label',name)
  b.style.backgroundColor=colors[i];$('palette').append(b)
 }
 pick('palette',0,value=>color=value)
 pick('weights',1,value=>size=Number(value))
 pick('pens',0,value=>{
  tool=value;label.hidden=value!=='text'
  hint(value==='erase'?'点按或划过要删除的整笔、图形或文字':value==='text'?'输入文字后，点画板放置标注':'在白色区域绘制，完成后发送')
  if(!label.hidden)label.focus()
 })
 function position(e){
  const r=canvas.getBoundingClientRect()
  return [Math.max(0,Math.min(width,Math.round((e.clientX-r.left)*width/r.width))),
   Math.max(0,Math.min(height,Math.round((e.clientY-r.top)*height/r.height)))]
 }
 canvas.onpointerdown=e=>{
  if(active||!e.isPrimary||e.button!==0)return
  if(tool!=='erase'&&(marks.length>=maxMarks||points>=maxPoints-1))return hint('画板已满，请先发送或撤销几笔')
  const xy=position(e),mark={tool,color,size,xy}
  if(tool==='text'){
   if(!label.value.trim()){hint('先输入标注文字');label.focus();return}
   commit([...marks,{...mark,label:label.value.trim()}])
   return
  }
  if(tool==='arrow'||tool==='box')xy.push(...xy)
  canvas.setPointerCapture(e.pointerId)
  active={id:e.pointerId,mark}
  if(tool==='erase'){
   active.kept=marks
   active.hit=new Map(marks.map(m=>[m,hitTest(canvas,m)]))
   erase(...xy)
  }
  refresh()
 }
 canvas.onpointermove=e=>{
  if(active?.id!==e.pointerId)return
  const {tool,xy}=active.mark,[x,y]=position(e)
  if(tool==='erase')erase(x,y)
  else if(tool==='arrow'||tool==='box')xy.splice(2,2,x,y)
  else if(points+xy.length/2>=maxPoints)hint('画板已满，请先发送或撤销几笔')
  else if(Math.hypot(x-xy.at(-2),y-xy.at(-1))>=3)xy.push(x,y)
  refresh()
 }
 canvas.onpointerup=e=>{
  if(active?.id!==e.pointerId)return
  canvas.onpointermove(e)
  const {mark,kept}=active;active=null
  if(kept&&kept.length===marks.length)return refresh()
  commit(kept||[...marks,mark])
 }
 canvas.onlostpointercapture=canvas.onpointercancel=e=>{
  if(active?.id===e.pointerId){active=null;refresh()}
 }
 undo.onclick=()=>{future.push(marks);marks=past.pop();refresh()}
 redo.onclick=()=>{past.push(marks);marks=future.pop();refresh()}
 function reset(){
  version++;active=null;points=0;marks=[];past.length=future.length=0;pending=false;label.value=''
  hint(tool==='text'?'输入文字后，点画板放置标注':'在白色区域绘制，完成后发送')
  refresh()
 }
 $('clearBoard').onclick=()=>commit([])
 submit.onclick=async()=>{
  const current=version
  if(!canvas.getContext('2d').getImageData(0,0,width,height).data.some((v,i)=>i%4===3&&v>0))
   return hint('画板为空，请先绘制内容')
  pending=true;refresh()
  try{await send('board',{drawing:validateDrawing(marks)})}
  finally{if(version===current){pending=false;refresh()}}
 }
 reset()
 return reset
}

export function boardViewer(){
 const popup=$('viewDrawing'),canvas=$('drawing')
 function show(){
  if(!popup.open)popup.showModal()
  canvas.classList.remove('enlarged')
  $('zoomDrawing').textContent='放大画板'
  $('drawingScroll').scrollTo(0,0)
 }
 $('openDrawing').onclick=show
 $('closeDrawing').onclick=()=>popup.close()
 $('zoomDrawing').onclick=()=>{
  const zoom=canvas.classList.toggle('enlarged')
  $('zoomDrawing').textContent=zoom?'还原画板':'放大画板'
 }
 return {
  receive(marks){
   render(canvas,marks)
   $('openDrawing').hidden=false
   canvas.setAttribute('aria-label','画板回复 '+marks.filter(m=>m.tool==='text').map(m=>m.label).join(' '))
   show()
  },
  clear(){
   popup.close()
   $('openDrawing').hidden=true
   canvas.removeAttribute('aria-label')
   render(canvas,[])
  }
 }
}
