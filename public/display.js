// This authenticated loopback path only feeds the Mac WebRTC sender. The
// phone never has access to the native JPEG source or a second media path.
export async function mainDisplay(auth,id,signal,failed){
 const canvas=document.createElement('canvas'),ctx=canvas.getContext('2d',{alpha:false})
 let after=0,timer,stream,latest
 const stop=()=>{
  clearTimeout(timer)
  latest?.close()
  stream?.getTracks().forEach(track=>track.stop())
  canvas.width=canvas.height=0
 }
 signal.addEventListener('abort',stop,{once:true})
 async function read(){
  const r=await fetch('/display',{method:'POST',headers:{'Content-Type':'application/json'},
   body:JSON.stringify({auth,id,after}),signal:AbortSignal.any([signal,AbortSignal.timeout(12000)])})
  if(r.status===204)return
  if(!r.ok)throw Error('display')
  const image=await createImageBitmap(await r.blob())
  if(signal.aborted){image.close();throw Error('display')}
  latest?.close()
  latest=image
  after=Number(r.headers.get('X-Frame'))
  if(!stream){
   canvas.width=image.width;canvas.height=image.height
   stream=canvas.captureStream(15)
  }
 }
 async function tick(){
  if(signal.aborted)return
  try{
   await read()
   if(signal.aborted)return
   // A static screen may only yield one system frame. Repeat it for new RTP receivers.
   if(latest)ctx.drawImage(latest,0,0,canvas.width,canvas.height)
   timer=setTimeout(tick,60)
  }catch{if(!signal.aborted)failed()}
 }
 while(!stream){
  await read()
  if(!stream)await new Promise(resolve=>setTimeout(resolve,75))
 }
 ctx.drawImage(latest,0,0)
 timer=setTimeout(tick,60)
 return stream
}
