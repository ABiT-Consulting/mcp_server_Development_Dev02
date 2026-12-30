import { DatabaseSync } from 'node:sqlite';
import { lstatSync } from 'node:fs';
import path from 'node:path';

// The domain locks accounts after four failures in fifteen minutes. Reserve at
// most two password checks in a rolling window, before any user kinit. Both
// successful and failed checks consume the same durable, shared SID budget.
export const AD_LOGIN_ATTEMPTS = 2;
export const AD_LOGIN_WINDOW_MS = 900000;
const SID = /^S-1-5-21-(?:[1-9][0-9]{0,9}-){3}[1-9][0-9]{0,9}$/;
const COLUMNS = ['sid', 'previous_at', 'latest_at'];
function failure() {
  return Object.assign(new Error('Active Directory sign-in failed.'), {code:'AD_AUTH_FAILED'});
}
function validSid(sid) {
  return typeof sid === 'string' && SID.test(sid) &&
    sid.split('-').slice(4).every(value => Number(value) <= 4294967295);
}
function assertSchema(db) {
  const columns=db.prepare('PRAGMA table_info(auth_ad_login_budget)').all();
  if(columns.length!==COLUMNS.length || columns.some((row,index)=>row.name!==COLUMNS[index]) ||
      columns[0].type!=='TEXT' || columns[0].pk!==1 ||
      columns[1].type!=='INTEGER' || columns[2].type!=='INTEGER' || columns[2].notnull!==1 ||
      db.prepare('SELECT value FROM auth_meta WHERE key=?').get('ad_login_budget_version')?.value!=='1')throw failure();
  const resource=db.prepare('SELECT value FROM auth_meta WHERE key=?').get('resource')?.value;
  if(typeof resource!=='string' || !resource.endsWith('/mcp'))throw failure();
  db.prepare('SELECT sid,user_id,expires_at FROM auth_sessions LIMIT 0').all();
  if(db.prepare('PRAGMA journal_mode').get()?.journal_mode!=='wal')throw failure();
}
// Called only by the gateway's normal auth schema initialization. Credential
// attempts never create/recreate storage, reset budgets, or touch key material.
export function prepareAdLoginBudget(db) {
  try {
    const existing=db.prepare('SELECT value FROM auth_meta WHERE key=?').get('ad_login_budget_version');
    if(existing && existing.value!=='1')throw failure();
    db.exec('CREATE TABLE IF NOT EXISTS auth_ad_login_budget (sid TEXT PRIMARY KEY, previous_at INTEGER, latest_at INTEGER NOT NULL, CHECK(previous_at IS NULL OR previous_at <= latest_at));');
    db.prepare('INSERT OR IGNORE INTO auth_meta(key,value) VALUES (?,?)').run('ad_login_budget_version','1');
    assertSchema(db);
  } catch { throw failure(); }
}
function privateDatabase(databasePath) {
  if(typeof databasePath!=='string' || !path.isAbsolute(databasePath) ||
      path.resolve(databasePath)!==databasePath || path.basename(databasePath)!=='auth.sqlite')throw failure();
  let current=databasePath;
  while(true){
    const info=lstatSync(current);
    if(info.isSymbolicLink())throw failure();
    const parent=path.dirname(current);
    if(parent===current)break;
    current=parent;
  }
  const info=lstatSync(databasePath,{bigint:true});
  const parent=lstatSync(path.dirname(databasePath),{bigint:true});
  if(!info.isFile() || info.nlink!==1n || info.size===0n || !parent.isDirectory())throw failure();
  if(process.platform!=='win32' &&
      ((info.mode&0o7777n)!==0o600n || (parent.mode&0o7777n)!==0o700n ||
       info.uid!==BigInt(process.geteuid()) || parent.uid!==info.uid))throw failure();
  return info;
}
function unchanged(databasePath,before) {
  const after=privateDatabase(databasePath);
  if(after.dev!==before.dev || after.ino!==before.ino)throw failure();
}
export function assertAdLoginBudget(databasePath) {
  let db;
  try {
    const before=privateDatabase(databasePath);
    db=new DatabaseSync(databasePath,{readOnly:true});
    assertSchema(db);unchanged(databasePath,before);
    return Object.freeze({ready:true,version:1,attempts:AD_LOGIN_ATTEMPTS,windowMs:AD_LOGIN_WINDOW_MS});
  } catch { throw failure(); }
  finally { try{db?.close();}catch{} }
}
// Clock injection is for trusted fixtures only. Production uses the fixed
// reservation below; there is no configurable allowance or reset operation.
export function createAdLoginBudget({now=Date.now}={}) {
  if(typeof now!=='function')throw failure();
  return function reserve({databasePath,sid}={}) {
    let db,transaction=false;
    try {
      if(!validSid(sid))throw failure();
      const before=privateDatabase(databasePath);
      db=new DatabaseSync(databasePath);
      db.exec('PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL;');
      assertSchema(db);unchanged(databasePath,before);
      // Cross-process serialization counts in-flight attempts, including callers
      // reaching the native login endpoint without a gateway browser session.
      db.exec('BEGIN IMMEDIATE');transaction=true;
      const time=now();
      if(!Number.isSafeInteger(time) || time<0)throw failure();
      const row=db.prepare('SELECT previous_at,latest_at FROM auth_ad_login_budget WHERE sid=?').get(sid);
      if(row && (!Number.isSafeInteger(row.latest_at) || row.latest_at<0 || row.latest_at>time ||
          (row.previous_at!==null && (!Number.isSafeInteger(row.previous_at) ||
           row.previous_at<0 || row.previous_at>row.latest_at))))throw failure();
      const cutoff=time-AD_LOGIN_WINDOW_MS;
      if(row?.previous_at!==null && row?.previous_at!==undefined && row.previous_at>cutoff)throw failure();
      const previous=row && row.latest_at>cutoff ? row.latest_at : null;
      db.prepare('INSERT INTO auth_ad_login_budget(sid,previous_at,latest_at) VALUES (?,?,?) ON CONFLICT(sid) DO UPDATE SET previous_at=excluded.previous_at,latest_at=excluded.latest_at').run(sid,previous,time);
      unchanged(databasePath,before);
      db.exec('COMMIT');transaction=false;
      return Object.freeze({reserved:true});
    } catch {
      if(transaction){try{db.exec('ROLLBACK');}catch{}}
      throw failure();
    } finally { try{db?.close();}catch{} }
  };
}
export const reserveAdLoginAttempt=createAdLoginBudget();
