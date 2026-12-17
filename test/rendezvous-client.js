import {PROTOCOL} from '../direct/signed-session.js'

export function client(url,id){
 async function post(data){
  const response=await fetch(url,{method:'POST',redirect:'error',
   headers:{'Content-Type':'application/json'},body:JSON.stringify({id,...data})})
  const result=await response.json()
  if(!response.ok)throw Error(result.error)
  return result
 }
 function deliver(action,{role,session,expiresAt},message,signature){
  return post({action,packet:{protocol:PROTOCOL,role,session,expiresAt,
   message:message.toString('base64'),signature:signature.toString('base64')}})
 }
 return {post,deliver,challenge:operation=>post({action:'challenge',operation})}
}
