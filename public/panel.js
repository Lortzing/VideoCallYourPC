import {hostDesk} from './desk.js'
// The floating window has its own capability. Never join the console lock,
// negotiate media, or keep a call alive on behalf of an absent browser.
const auth=location.hash.slice(1)
history.replaceState(null,'','/tools')
let id
async function api(path,data={}){
 const response=await fetch('/'+path,{method:'POST',headers:{'Content-Type':'application/json'},
  body:JSON.stringify({auth,id,...data}),signal:AbortSignal.timeout(8000)})
 if(!response.ok)throw Error('服务不可用')
 return response.json()
}
const desk=hostDesk(api,null,()=>false,()=>api('end',{reason:'hangup'}),true)
async function refresh(){
 try{
  const result=await api('tools/status')
  id=result.id||null
  desk.call(id,result.ready)
  desk.confirm(result.confirmed)
 }catch{
  id=null;desk.call(null,false)
  document.getElementById('toolState').textContent='连接中断'
 }
 setTimeout(refresh,700)
}
refresh()
