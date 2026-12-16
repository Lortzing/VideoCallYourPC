// Fixed drawing coordinates keep the phone and desktop independent of DPI.
// Only bounded drawing primitives cross the wire, never HTML or image URLs.
export const width=1080,height=720
export const colors=['#142d38','#147e64','#155dce','#d53544','#c66a05']
export const maxPoints=4400,maxMarks=128
export function validateDrawing(items){
 if(!Array.isArray(items)||!items.length||items.length>maxMarks)throw Error('invalid drawing')
 let points=0
 const marks=items.map(({tool,color,size,xy,label})=>{
  if(!['pen','arrow','box','text'].includes(tool)||!colors.includes(color)||![5,10,18].includes(size)||
     !Array.isArray(xy)||xy.length<2||xy.length%2||(points+=xy.length/2)>maxPoints||
     !xy.every((n,i)=>Number.isInteger(n)&&n>=0&&n<=(i%2?height:width)))throw Error('invalid mark')
  if((tool==='box'||tool==='arrow')&&xy.length!==4)throw Error('invalid shape')
  const mark={tool,color,size,xy}
  if(tool==='text'){
   if(xy.length!==2||typeof label!=='string'||!label.trim()||label.length>60)throw Error('invalid label')
   mark.label=label
  }
  return mark
 })
 if(new TextEncoder().encode(JSON.stringify(marks)).length>60000)throw Error('drawing too large')
 return marks
}

function pathOf({tool,size,xy}){
 const [x,y,a,b]=xy,p=new Path2D()
 if(tool==='box'){p.rect(x,y,a-x,b-y);return p}
 p.moveTo(x,y)
 if(xy.length===2)p.lineTo(x+0.01,y)
 for(let i=2;i<xy.length;i+=2)p.lineTo(xy[i],xy[i+1])
 if(tool==='arrow'){
  const angle=Math.atan2(b-y,a-x),length=22+size*1.5
  for(const sign of [1,-1]){
   p.moveTo(a,b)
   p.lineTo(a-length*Math.cos(angle+sign*0.52),b-length*Math.sin(angle+sign*0.52))
  }
 }
 return p
}
function textBounds(ctx,{size,label,xy:[x,y]}){
 const font=24+size*2
 ctx.font='600 '+font+'px "PingFang SC", sans-serif'
 ctx.textBaseline='top'
 const w=Math.min(width-12,ctx.measureText(label).width)
 return {left:Math.min(x,width-w-6),top:Math.min(y,height-font-4),w,font}
}
export function render(canvas,marks){
 const ctx=canvas.getContext('2d')
 ctx.clearRect(0,0,width,height)
 ctx.lineCap=ctx.lineJoin='round'
 for(const mark of marks){
  ctx.lineWidth=mark.size
  ctx.strokeStyle=ctx.fillStyle=mark.color
  if(mark.tool==='text'){
   const {left,top,w}=textBounds(ctx,mark)
   ctx.fillText(mark.label,left,top,w)
  }else ctx.stroke(pathOf(mark))
 }
}
// Erase the object itself so its coordinates and text never leave the Mac.
export function hitTest(canvas,mark){
 const ctx=canvas.getContext('2d')
 if(mark.tool==='text'){
  const {left,top,w,font}=textBounds(ctx,mark)
  return (x,y)=>x>=left&&x<=left+w&&y>=top&&y<=top+font
 }
 const path=pathOf(mark)
 return (x,y)=>{
  ctx.lineWidth=mark.size+20
  return ctx.isPointInStroke(path,x,y)
 }
}
