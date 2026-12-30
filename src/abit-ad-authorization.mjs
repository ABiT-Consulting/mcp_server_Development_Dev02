/**
 * Bounded, coalesced online authorization for existing AD identities.
 * Only successful directory proof is cached; every proof expires within 300s.
 * No passwords, Kerberos caches, native cookies or long-lived credentials enter this module.
 */
import { validateAdConfiguration } from './abit-ad-profile.mjs';
export const AD_AUTHORIZATION_TTL_SECONDS=300;
const MAX_ENTRIES=1024,RETRY_SECONDS=5;
const denied=()=>Object.assign(new Error('Company account access is unavailable.'),{code:'AD_DIRECTORY_DENIED',status:403});
const unavailable=()=>Object.assign(new Error('Company directory authorization is temporarily unavailable.'),{code:'AD_DIRECTORY_UNAVAILABLE',status:503});
export function createAdAuthorization({configuration,check,now=()=>Date.now(),onDenied=()=>{},onUnavailable=()=>{}}={}) {
  const config=validateAdConfiguration(configuration),entries=new Map();
  if(check!==undefined&&typeof check!=='function')throw new Error('Invalid AD authorization checker.');
  if(typeof now!=='function'||typeof onDenied!=='function'||typeof onUnavailable!=='function')throw new Error('Invalid AD authorization callbacks.');
  let closed=false,checker=check;
  const time=()=>Math.floor(now()/1000);
  function sidFor(userId) {
    const prefix='user/console/~ad:'+config.domainSid+'-';
    const rid=typeof userId==='string'&&userId.startsWith(prefix)?userId.slice(prefix.length):'';
    if(!/^[1-9][0-9]{0,9}$/.test(rid)||Number(rid)>4294967295)throw denied();
    return config.domainSid+'-'+rid;
  }
  const notify=(callback,userId)=>{try{callback(userId);}catch{/* Authorization remains denied even if resource cleanup fails. */}};
  async function requireIdentity(userId) {
    const sid=sidFor(userId);
    if(closed)throw unavailable();
    let entry=entries.get(userId);
    if(entry?.expiresAt>time())return Object.freeze({expiresAt:entry.expiresAt});
    if(entry?.pending)return entry.pending;
    if(entry?.retryAt>time())throw unavailable();
    if(!entry){
      // Entries are added only for immutable identities already authenticated by
      // the gateway. Never evict a query that still owns an in-flight decision.
      if(entries.size>=MAX_ENTRIES){
        for(const [key,value] of entries){if(!value.pending){entries.delete(key);break;}}
        if(entries.size>=MAX_ENTRIES)throw unavailable();
      }
      entry={expiresAt:0,retryAt:0,pending:null};entries.set(userId,entry);
    }
    const started=time();
    entry.pending=Promise.resolve().then(async()=>{
      try{
        checker||=(await import('./abit-ad-auth.mjs')).checkAdAccountStatus;
        const proof=await checker({sid,configuration:config});
        if(closed||entries.get(userId)!==entry)throw denied();
        if(!proof||typeof proof!=='object'||Array.isArray(proof)||typeof proof.allowed!=='boolean')throw unavailable();
        if(proof.allowed===false){entries.delete(userId);notify(onDenied,userId);throw denied();}
        const expiresAt=started+AD_AUTHORIZATION_TTL_SECONDS;
        if(expiresAt<=time())throw unavailable();
        entry.expiresAt=expiresAt;entry.retryAt=0;
        // Refresh insertion order only after a successful proof.
        entries.delete(userId);entries.set(userId,entry);
        return Object.freeze({expiresAt});
      }catch(error){
        if(error?.code==='AD_DIRECTORY_DENIED')throw error;
        entry.expiresAt=0;entry.retryAt=time()+RETRY_SECONDS;
        if(!closed&&entries.get(userId)===entry)notify(onUnavailable,userId);
        throw unavailable();
      }finally{entry.pending=null;}
    });
    return entry.pending;
  }
  return Object.freeze({
    require:requireIdentity,
    forget(userId){entries.delete(userId);},
    close(){closed=true;entries.clear();}
  });
}
