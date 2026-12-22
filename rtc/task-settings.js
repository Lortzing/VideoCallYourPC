// Explicit, offline, local-only export. Never open a scheduler or restore permissions.
import {DatabaseSync} from 'node:sqlite'
import {lstatSync,writeFileSync} from 'node:fs'
import {join} from 'node:path'
import {pathToFileURL} from 'node:url'
import {schedules,taskPlan} from '../cron.js'

function requireSafe(valid) { if (!valid) throw Error('invalid settings') }

export function exportSettings(source,destination,now=Date.now()) {
 const path=join(source,'tasks-v1.sqlite')
 for (const [file,kind] of [[source,'dir'],[path,'db'],[destination,'dir']]) {
  const stat=lstatSync(file)
  requireSafe(stat.uid===process.getuid() && !(stat.mode&0o077) &&
     (kind==='db'?stat.isFile() && stat.nlink===1 && stat.size<=32*1024*1024:stat.isDirectory()))
 }
 const db=new DatabaseSync(path,{readOnly:true})
 let data
 try {
  db.exec('PRAGMA trusted_schema=OFF; PRAGMA query_only=ON')
  data=JSON.parse(db.prepare('SELECT value FROM state WHERE id=1').get().value)
 } finally {db.close()}
 requireSafe(data.version===1 && Array.isArray(data.tasks) && data.tasks.length<=30)
 const tasks=[]
 for (const t of data.tasks) {
  if (t.mode!=='skydive' || !schedules.includes(t.schedule) || t.submitted!==0 || t.revoked ||
      t.sending || t.pending || t.closed || t.imported || t.target || t.history?.length) continue
  const {id,name,prompt,schedule,mode,limit,submitted}=t
  requireSafe(typeof id==='string' && /^[\w-]{1,80}$/.test(id) && typeof name==='string' &&
      name.isWellFormed() && name.length<=60 && !name.includes('\0') && typeof prompt==='string' && prompt.trim() &&
      prompt.isWellFormed() && prompt.length<=1800 && !prompt.includes('\0') && Number.isInteger(limit) && limit>=1 &&
      limit<=100 && (schedule!=='timed'||limit===1))
  let plan
  try { plan=taskPlan(t,now) } catch { continue }
  const {next,...fields}=plan
  tasks.push({id,name,prompt,schedule,mode,limit,submitted,...fields})
 }
 requireSafe(tasks.length && new Set(tasks.map(t=>t.id)).size===tasks.length)
 writeFileSync(join(destination,'task-settings-v1.json'),JSON.stringify({version:1,kind:'vcpc-settings',tasks}),
               {mode:0o600,flag:'wx',flush:true})
 return {saved:tasks.length,skipped:data.tasks.length-tasks.length}
}

if (process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href) {
 try {
  requireSafe(process.argv.length===5 && process.argv[2]==='--export-local-prompts')
  const {saved,skipped}=exportSettings(process.argv[3],process.argv[4])
  console.log('已保存 '+saved+' 份含提示词的本地配置，跳过 '+skipped+' 项。恢复前核对执行记录。')
 } catch {
  console.error('未导出。请退出应用，检查源库、私有目录、可备份项目及同名文件。')
  process.exitCode=1
 }
}
