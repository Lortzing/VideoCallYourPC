import {spawn,execFileSync} from 'node:child_process'
import {existsSync,statSync,mkdirSync,copyFileSync} from 'node:fs'

// This child has no microphone, capture, pairing or console privileges.
export function startFloating(secret){
 const unavailable=()=>console.warn('桌面悬浮球不可用，请使用 Chrome 控制台的通话悬浮球')
 try{
  const bundle='.local/VideoCallYourPC Tools.app/Contents'
  const binary=bundle+'/MacOS/floating'
  mkdirSync(bundle+'/MacOS',{recursive:true})
  if(!existsSync(bundle+'/Info.plist')||statSync(bundle+'/Info.plist').mtimeMs<statSync('Floating.plist').mtimeMs)
   copyFileSync('Floating.plist',bundle+'/Info.plist')
  if(!existsSync(binary)||statSync(binary).mtimeMs<statSync('Floating.swift').mtimeMs)
   execFileSync('swiftc',['Floating.swift','-o',binary],{timeout:30000})
  const panel=spawn(binary,[],{stdio:['pipe','ignore','inherit']})
  panel.on('error',unavailable)
  panel.stdin.on('error',()=>{})
  panel.stdin.write(secret+'\n')
  process.once('exit',()=>{if(panel.exitCode===null)panel.kill()})
  return panel
 }catch{unavailable()}
}
