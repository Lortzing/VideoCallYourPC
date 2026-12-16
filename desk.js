import {createHash,randomBytes} from 'node:crypto'
import {readFileSync,writeFileSync,renameSync,existsSync} from 'node:fs'
import {validateDrawing} from './public/ink.js'
import {createTasks} from './tasks.js'

export const token=()=>randomBytes(24).toString('base64url')
export const digest=value=>createHash('sha256').update(value).digest('hex')
const lifetime=30*86400
export const cookie=value=>'__Host-vcpc='+value+'; Secure; HttpOnly; Path=/; SameSite=Strict; Max-Age='+(value?lifetime:0)
export function message(kind,text,drawing){
 if(kind==='board')return {kind,drawing:validateDrawing(drawing)}
 if(kind==='ring')return {kind}
 if(kind!=='voice'||typeof text!=='string'||!text.trim()||text.length>300)throw Error('invalid reply')
 return {kind,text:text.trim()}
}

// Only a digest of the random device cookie is retained on disk. Active call IDs,
// one-time invitations and active captures do not survive a restart.
export function createDesk(file,{push=async()=>{},...options}={}){
 const db=existsSync(file)?JSON.parse(readFileSync(file,'utf8')):{devices:[],tasks:[]}
 function save(){
  writeFileSync(file+'.tmp',JSON.stringify(db),{mode:0o600})
  renameSync(file+'.tmp',file)
 }
 const device=id=>db.devices.find(d=>d.id===id&&d.expires>Date.now())
 const list=()=>db.devices.filter(d=>device(d.id)).map(({id,name,expires,direct})=>({id,name,expires,mode:direct?.mode}))
 function setDirect(id,mode,sink){
  const d=device(id)
  if(!d||!['off','open','voice'].includes(mode))throw Error('请重新检查设备')
  if(mode==='voice'&&(typeof sink!=='string'||!sink||sink.length>256||sink==='default'))throw Error('请先选择明确的播放设备')
  const previous=d.direct
  if(mode==='off')delete d.direct
  else d.direct=mode==='voice'?{mode,sink}:{mode}
  try{save()}catch(e){d.direct=previous;throw e}
 }
 function identify(header=''){
  const key=header.match(/(?:^|;\s*)__Host-vcpc=([\w-]{32})(?:;|$)/)?.[1]
  if(key)return db.devices.find(d=>d.hash===digest(key)&&d.expires>Date.now())
 }
 function remember(name){
  db.devices=db.devices.filter(d=>device(d.id))
  if(db.devices.length>=12)throw Error('最多保留 12 台设备，请先移除旧设备')
  const key=token(),id=token()
  const label=typeof name==='string'&&name.trim()?name.trim().slice(0,32):'我的手机'
  db.devices.push({hash:digest(key),id,name:label,expires:Date.now()+lifetime*1000,inbox:[]})
  save()
  return {id,key}
 }
 function notify(id,text){
  const d=device(id)
  if(!d)throw Error('设备已失效')
  const item={id:token(),at:Date.now(),text}
  d.inbox=[...d.inbox.slice(-19),item]
  save()
  // Optional, operator-configured relay receives no prompt, text or identifier.
  void push().catch(()=>console.warn('外部提醒发送失败，消息已保留在手机收件箱'))
 }
 const tasks=createTasks({...options,db,save,notify,device})
 function revoke(id){
  if(!device(id))return
  db.devices=db.devices.filter(d=>d.id!==id)
  tasks.disableFor(id)
  save()
 }
 return {device,list,setDirect,identify,remember,revoke,notify,tasks}
}
