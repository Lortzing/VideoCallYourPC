import {directPeerPolicy,assertDirectPair} from './ice-policy.js'

// Local simulation only. The caller owns authentication and delivery.
// Pair types must come from local transport stats, never a signaling message.
export function negotiation(){
 const peers=new Map([['mac',directPeerPolicy()],['phone',directPeerPolicy()]])
 const described=new Set()
 let closed=false
 // Type-only simulation cannot attest a live transport.
 let direct=false
 function check(fn){
  if(closed)throw Error('negotiation-closed')
  try{return fn()}catch(error){
   closed=true
   direct=false
   throw error
  }
 }
 return {
  description(side,sdp){
   check(()=>{
    if(!peers.has(side))throw Error('invalid-side')
    peers.get(side).description(sdp)
    described.add(side)
   })
  },
  trickle(side,batch){
   return check(()=>{
    if(!peers.has(side))throw Error('invalid-side')
    return peers.get(side).trickle(batch)
   })
  },
  selected(localType,remoteType){
   check(()=>{
    if(described.size!==2)throw Error('incomplete-negotiation')
    direct=assertDirectPair(localType,remoteType)
   })
  },
  pathLost(){direct=false},
  get pairTypesAllowed(){return direct&&!closed},
  close(){closed=true;direct=false}
 }
}
