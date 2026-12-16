import {spawn,execFileSync} from 'node:child_process'
import {existsSync,statSync} from 'node:fs'

function binary(){
 const path='.local/display'
 if(!existsSync(path)||statSync(path).mtimeMs<statSync('Display.swift').mtimeMs)
  execFileSync('swiftc',['-parse-as-library','Display.swift','-o',path],{timeout:30000})
 return path
}

// Only called by the Mac's explicit permission button, never by a phone.
export function requestDisplay(){
 const child=spawn(binary(),['request'],{stdio:'ignore'})
 return new Promise(resolve=>{
  child.on('error',()=>resolve(false))
  child.on('exit',code=>resolve(code===0))
 })
}

export function displaySource(testing,onStop){
 const child=spawn(binary(),[testing?'test':'main'],{stdio:['pipe','pipe','ignore']})
 let ended=false,header=Buffer.alloc(4),frame,offset=0
 const source={seq:0,image:null,stop}
 const startup=setTimeout(()=>fail('display'),9000)
 function stop(){
  if(ended)return
  ended=true
  clearTimeout(startup)
  source.image=frame=null
  child.stdin.destroy()
  child.stdout.destroy()
  if(child.exitCode===null)child.kill()
 }
 function fail(reason){
  if(ended)return
  stop()
  onStop(reason)
 }
 child.on('error',()=>fail('display'))
 child.on('exit',code=>fail(code===2?'permission':'display'))
 child.stdout.on('error',()=>fail('display'))
 child.stdout.on('data',chunk=>{
  while(!ended&&chunk.length){
   const dest=frame||header
   const n=chunk.copy(dest,offset)
   offset+=n
   chunk=chunk.subarray(n)
   if(offset!==dest.length)continue
   offset=0
   if(!frame){
    const length=header.readUInt32BE()
    if(length<4||length>2*1024*1024)return fail('display')
    frame=Buffer.allocUnsafe(length)
   }else{
    if(frame.readUInt16BE(0)!==0xffd8||frame.readUInt16BE(frame.length-2)!==0xffd9)return fail('display')
    clearTimeout(startup)
    source.image=frame
    source.seq++
    frame=null
   }
  }
 })
 return source
}
