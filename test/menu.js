// Exercise the actual menu IPC without launching AppKit or touching settings.
import {spawn} from 'node:child_process'
import {once} from 'node:events'
import assert from 'node:assert/strict'
import {createInterface} from 'node:readline'
import {setTimeout} from 'node:timers/promises'
const server=spawn(process.execPath,['server.js'],{
 env:{PATH:process.env.PATH,HOME:process.env.HOME,VC_TEST:'1',LAN_IP:'127.0.0.1',VC_MENU:'1'},
 stdio:['pipe','pipe','inherit']
})
const done=once(server,'exit')
const timeout=setTimeout(12000,null,{ref:false}).then(()=>{throw Error('menu IPC timeout')})
try{
 const lines=createInterface({input:server.stdout})
 const [status]=await Promise.race([once(lines,'line'),timeout])
 assert.match(status,/^STATUS 服务运行中 · 0 项任务$/)
 server.stdin.end('end\n')
 const [code]=await Promise.race([done,timeout])
 assert.equal(code,0)
 console.log('PASS menu status, no admin URL and child shutdown on pipe close')
}finally{
 if(server.exitCode===null)server.kill()
 await done
}
