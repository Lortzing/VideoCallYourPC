// Local integration server. The host provisions public keys out of band.
// Only signed, completed data-channel descriptions cross the HTTP boundary.
//
// Two modes:
//   listenLocal({macKey,now})                 owner binds and revokes routes directly
//   listenLocal({macKey,now,enrollOnly:true}) no bind/replace/revoke; a route exists only
//                                             after a signed two-sided enrollment, and the
//                                             owner revokes by phone key (revokePhone)
import {createServer} from 'node:http'
import {startSignaling} from './signaling-service.js'

export async function listenLocal({macKey,now=Date.now,enrollOnly=false,routeDirectory}){
 const authority=port=>'127.0.0.1:'+port
 const {port,...api}=await startSignaling({macKey,now,enrollOnly,routeDirectory,
  createServer,bindAddress:'127.0.0.1',port:0,authority})
 return {...api,url:'http://'+authority(port)+'/v1'}
}
