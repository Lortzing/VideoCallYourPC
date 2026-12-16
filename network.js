import {isIPv4} from 'node:net'
import {readFileSync} from 'node:fs'
import {X509Certificate} from 'node:crypto'

// A private overlay can provide reachability from outside the LAN. Never
// publish the console, bind a wildcard, or create routes on the user's Mac.
export function phoneConfig(ip,env){
 const [a,b]=ip.split('.').map(Number)
 if(!isIPv4(ip)||!(a===127||a===10||a===172&&b>=16&&b<=31||a===192&&b===168||a===100&&b>=64&&b<=127))
  throw Error('仅支持回环、局域网或私有组网 IPv4')
 const hostname=env.VC_HOSTNAME
 if(hostname||env.VC_CERT||env.VC_KEY){
  if(!/^(?:[a-z0-9][a-z0-9-]*\.)+[a-z]+$/.test(hostname||'')||!env.VC_CERT||!env.VC_KEY)throw Error('请同时配置私网主机名、证书链和私钥')
  const cert=readFileSync(env.VC_CERT),leaf=new X509Certificate(cert)
  if(!leaf.checkHost(hostname)||Date.parse(leaf.validTo)<=Date.now()||Date.parse(leaf.validFrom)>Date.now())throw Error('证书与主机名不符或不在有效期')
  return {origin:'https://'+hostname+':18443',tls:{cert,key:readFileSync(env.VC_KEY)}}
 }
 return {origin:'https://'+ip+':18443'}
}
export function notificationRelay(endpoint){
 if(!endpoint)return
 const url=new URL(endpoint)
 if(url.protocol!=='https:'||url.username||url.password)throw Error('通知地址必须使用 HTTPS')
 return async()=>{
  const response=await fetch(url,{method:'POST',redirect:'error',body:'VideoCallYourPC 有一条新提醒，请打开手机页面。',signal:AbortSignal.timeout(5000)})
  await response.body?.cancel()
  if(!response.ok)throw Error('relay')
 }
}
