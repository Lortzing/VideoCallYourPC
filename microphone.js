import {execFileSync} from 'node:child_process'

const native=(...args)=>execFileSync('.local/microphone',args,{timeout:2500})
export function microphone(run=native){
 let previous,warning=''
 const inspect=()=>JSON.parse(run())
 function status(){
  const {installed,available,input,target}=inspect()
  return {installed,available,selected:input===target,warning}
 }
 function restore(){
  if(!previous)return
  try{
   const {input,target}=inspect()
   if(input===target)run(target,previous)
   else if(!input)throw Error()
  }catch{
   warning='原输入未能恢复，请在系统设置中检查麦克风'
   console.warn(warning)
  }finally{previous=undefined}
 }
 function activate(){
  const {input,target,available}=inspect()
  if(!available||!input)throw Error('虚拟麦克风尚未就绪')
  if(input===target)return
  previous=input
  warning=''
  try{run(input,target)}catch{
   restore()
   throw Error('无法切换 Mac 输入，请检查声音设置')
  }
 }
 return {status,activate,restore}
}
