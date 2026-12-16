// Low-rate, latest-frame-only fallback. Use the same screen stream and
// authenticated origins as the call. One request per side at a time.
export function startPreview({host,stream,canvas,auth,id,metrics,onFrame,onFailure}){
 const controller=new AbortController()
 const {signal}=controller
 const video=host?document.createElement('video'):null
 const surface=host?document.createElement('canvas'):canvas
 const ctx=surface.getContext('2d',{alpha:false})
 let next,watchdog,after=0
 function stop(){
  clearTimeout(next);clearTimeout(watchdog)
  controller.abort()
  if(video){video.pause();video.srcObject=null}
  surface.width=surface.height=0
 }
 function progress(){
  clearTimeout(watchdog)
  watchdog=setTimeout(onFailure,8000)
 }
 function draw(source,width,height){
  if(surface.width!==width||surface.height!==height){
   surface.width=width;surface.height=height
  }
  ctx.drawImage(source,0,0,width,height)
 }
 async function send(){
  if(video.readyState<2||!video.videoWidth)return
  const scale=Math.min(1,1024/Math.max(video.videoWidth,video.videoHeight))
  draw(video,Math.round(video.videoWidth*scale),Math.round(video.videoHeight*scale))
  const blob=await new Promise(resolve=>surface.toBlob(resolve,'image/jpeg',0.68))
  if(signal.aborted||!blob)return
  const r=await fetch('/frame',{method:'POST',signal,body:blob,
   headers:{'Content-Type':'image/jpeg','Authorization':'Bearer '+auth,'X-Call-Id':id}})
  if(!r.ok)return
  const {seq}=await r.json()
  if(signal.aborted)return
  metrics.previewSent=seq
  progress()
 }
 async function receive(){
  const r=await fetch('/frame',{method:'POST',signal,headers:{'Content-Type':'application/json'},
   body:JSON.stringify({auth,id,after})})
  if(r.status!==200)return
  const bitmap=await createImageBitmap(await r.blob())
  try{
   if(signal.aborted)return
   draw(bitmap,bitmap.width,bitmap.height)
   after=Number(r.headers.get('X-Frame'))
   metrics.previewDisplayed=(metrics.previewDisplayed||0)+1
   metrics.width=bitmap.width;metrics.height=bitmap.height
   progress()
   if(metrics.previewDisplayed===1)onFrame()
  }finally{bitmap.close()}
 }
 async function tick(){
  if(signal.aborted)return
  try{await (host?send():receive())}
  catch{ /* Retry transient failures only until the last-frame watchdog expires. */ }
  if(!signal.aborted)next=setTimeout(tick,host?250:200)
 }
 progress()
 if(host){
  video.muted=true;video.playsInline=true;video.srcObject=stream
  video.play().then(tick,()=>{if(!signal.aborted)onFailure()})
 }else void tick()
 return stop
}
