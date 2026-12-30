// One browser approval per ERP sign-in. Native cookies remain server-side and
// are never accepted by the dashboard, console, attended or OAuth middleware.
import {randomBytes} from 'node:crypto';
const random=()=>randomBytes(32).toString('base64url');
const name='__Host-ar_pair';
export function createPairingSessions({time,cookie,setCookie,same,sameOrigin}){
  const entries=new Map();
  function reap(){
    for(const [key,s] of entries)if(s.expiresAt<=time()||(!s.used&&s.approveBy<=time()))entries.delete(key);
  }
  const timer=setInterval(reap,30000);timer.unref();
  function current(req){
    reap();
    if(req.path!=='/pair/approve')return null;
    const entry=entries.get(cookie(req,name));
    return entry&&!entry.used?entry:null;
  }
  function clear(req,res){
    const key=cookie(req,name);
    if(key){entries.delete(key);setCookie(res,name,'',0);}
  }
  return {
    clear,
    issue(req,res,result,email){
      clear(req,res);reap();
      const identity=result?.identity;
      if(entries.size>=100||!/^user\/console\/~erp:[a-f0-9]{64}$/.test(identity?._id)||
        identity.email?.toLowerCase()!==email||result.enrollmentRequired||identity.siteadmin||
        typeof result.cookie!=='string'||!result.cookie||/[\r\n\0]/.test(result.cookie))return false;
      const key=random();
      entries.set(key,{userId:identity._id,email,displayName:email,meshCookie:result.cookie,
        sessionId:'erp-'+random(),csrf:random(),scope:'pairing',approveBy:time()+180,expiresAt:time()+900});
      setCookie(res,name,key,180);
      return true;
    },
    current,
    confirm(req){
      const s=current(req);
      if(!s||!sameOrigin(req)||!same(req.body?.csrf,s.csrf)||!same(req.body?.sessionId,s.sessionId))
        throw Object.assign(Error('Approval session changed'),{status:403,code:'PAIRING_ACCOUNT_CHANGED'});
      s.used=true;
    },
    resolve(sid,userId){
      reap();
      for(const s of entries.values())if(s.used&&s.sessionId===sid&&s.userId===userId)return s;
      return null;
    },
    close(){clearInterval(timer);entries.clear();}
  };
}
