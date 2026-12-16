import {Cron} from './vendor/croner.js'

// Use only calendar matching. Croner has no callback and never starts a timer.
export function cronPlan(expression,from=Date.now()){
 if(typeof expression!=='string'||expression.length>128||/[\r\n]/.test(expression))throw Error('请输入单行 Cron 表达式')
 const cron=expression.trim().replace(/[ \t]+/g,' ')
 const fields=cron.split(' ')
 if(fields.length!==5)throw Error('需要五个字段，依次为分、时、日、月、星期')
 // Limit accepted syntax to conventional numeric fields and English month/day names.
 const names=[null,null,null,/^(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)$/i,/^(sun|mon|tue|wed|thu|fri|sat)$/i]
 for(const [i,field] of fields.entries()){
  const min=[0,0,1,1,0][i],max=[59,23,31,12,7][i]
  const value=field.replace(/[a-z]+/gi,name=>names[i]?.test(name)?'1':'!')
  const valid=value.split(',').every(part=>{
   if(!/^(?:\d{1,2}|(?:\*|\d{1,2}-\d{1,2})(?:\/[1-9]\d?)?)$/.test(part))return false
   return part.split('/')[0].split('-').every(n=>n==='*'||Number(n)>=min&&Number(n)<=max)
  })
  if(!valid||/[a-z]\d|\d[a-z]|\/[a-z]/i.test(field))
   throw Error(['分钟','小时','日期','月份','星期'][i]+'字段格式有误')
 }
 let next
 try{next=new Cron(cron,{mode:'5-part',domAndDow:false}).nextRun(new Date(from))?.getTime()}
 catch{throw Error('请检查 Cron 的数值范围、步长和起止顺序')}
 if(!Number.isFinite(next)||next<=from)throw Error('找不到有效的下一次执行时间，请检查日期')
 return {cron,next}
}

// Preview, create and resume all use the service's clock and local time zone.
export const schedules=['period','timed','cron']
export function taskPlan({schedule,minutes,at,cron},from=Date.now()){
 if(schedule==='period'&&at==null&&cron==null){
  if(!Number.isInteger(minutes)||minutes<1||minutes>1440)throw Error('请输入 1 至 1440 的整数分钟')
  return {minutes,next:from+minutes*60000}
 }
 if(schedule==='timed'&&minutes==null&&cron==null){
  if(typeof at!=='string'||!/^\d{4}-\d\d-\d\dT\d\d:\d\d$/.test(at))throw Error('请选择日期和时间')
  const [year,month,day,hour,min]=at.split(/[-T:]/).map(Number)
  const date=new Date(year,month-1,day,hour,min)
  // Reject normalized dates, including nonexistent local times during DST changes.
  if(date.getFullYear()!==year||date.getMonth()!==month-1||date.getDate()!==day||
     date.getHours()!==hour||date.getMinutes()!==min)throw Error('该日期或时间不存在')
  if(date.getTime()<=from)throw Error('定时时间已过，请选择未来时间重新创建')
  return {at,next:date.getTime()}
 }
 if(schedule==='cron'&&minutes==null&&at==null)return cronPlan(cron,from)
 throw Error('请只选择一种计划')
}
