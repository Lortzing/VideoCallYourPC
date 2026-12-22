// Single-Mac registry for HTTPS and isolated loopback enrollment. Only
// completed bindings survive restart. The directory is an owner-only input.
import {closeSync,lstatSync,openSync} from 'node:fs'
import {join} from 'node:path'
import {createHash} from 'node:crypto'
import {DatabaseSync} from 'node:sqlite'

function check(value){
 if(!value)throw Error('registration-store')
}

export function openRegistrations(directory,mac){
 let db
 try{
  const parent=lstatSync(directory)
  check(parent.isDirectory()&&parent.uid===process.getuid()&&(parent.mode&0o077)===0)
  const path=join(directory,'registrations.sqlite')
  let fresh=false
  try{
   closeSync(openSync(path,'wx',0o600))
   fresh=true
  }catch(error){if(error.code!=='EEXIST')throw error}
  const file=lstatSync(path)
  check(file.isFile()&&file.nlink===1&&file.uid===parent.uid&&(file.mode&0o077)===0)
  check(fresh||(file.size>0&&file.size<=1024*1024))
  db=new DatabaseSync(path)
  // Keep the exclusive lock until close. Two live services must never use
  // independent cached copies of one set of revoked/replaced registrations.
  db.exec('PRAGMA trusted_schema=OFF; PRAGMA locking_mode=EXCLUSIVE; PRAGMA synchronous=FULL; BEGIN EXCLUSIVE')
  const owner=createHash('sha256').update(mac).digest()
  if(fresh){
   db.exec(`CREATE TABLE owner (id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL, fingerprint BLOB NOT NULL) STRICT;
    CREATE TABLE bindings (phone BLOB PRIMARY KEY CHECK(length(phone)=65),
     route TEXT UNIQUE NOT NULL CHECK(length(route)=64)) STRICT`)
   db.prepare('INSERT INTO owner VALUES (1,1,?)').run(owner)
  }
  check(db.prepare('PRAGMA quick_check').get().quick_check==='ok')
  const row=db.prepare('SELECT version,fingerprint FROM owner WHERE id=1').get()
  check(row?.version===1&&owner.equals(row.fingerprint))
  const restored=db.prepare('SELECT phone,route FROM bindings LIMIT 65').all()
  db.exec('COMMIT')
  const insert=db.prepare('INSERT INTO bindings(phone,route) VALUES(?,?)')
  const replace=db.prepare('UPDATE bindings SET route=? WHERE phone=? AND route=?')
  const remove=db.prepare('DELETE FROM bindings WHERE phone=? AND route=?')
  return {
   restored,
   save(phone,previous,next){
    const result=previous===null?insert.run(phone,next):replace.run(next,phone,previous)
    check(result.changes===1)
   },
   revoke(phone,route){check(remove.run(phone,route).changes===1)},
   close(){db.close()}
  }
 }catch{
  db?.close()
  throw Error('registration-store')
 }
}
