import {createHash,randomBytes,randomUUID,timingSafeEqual} from 'node:crypto';
import {MeshClient} from './abit-mesh-client.mjs';

const sha=value=>createHash('sha256').update(value).digest('hex');
const escape=value=>String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const equal=(a,b)=>typeof a==='string'&&typeof b==='string'&&Buffer.byteLength(a)===Buffer.byteLength(b)&&timingSafeEqual(Buffer.from(a),Buffer.from(b));
const fault=(code,message)=>Object.assign(new Error(message),{code});

async function meshEnrollment({operation,baseUrl,cookie,tlsCa,userId,secret,token}){
  const client=new MeshClient({baseUrl,cookie,tlsCa,timeoutMs:15000});
  try{
    const identity=await client.connect();
    if(identity._id!==userId)throw fault('IDENTITY_MISMATCH','Account identity changed.');
    let pending=false;
    try{await client.listDevices();}
    catch(error){if(error.code==='MFA_SETUP_REQUIRED')pending=true;else throw error;}
    if(!pending)throw fault('MFA_ALREADY_CONFIGURED','Sign in with your existing verification method.');
    if(operation==='begin')return await client.beginTotpEnrollment();
    if(operation!=='verify')throw fault('INVALID_ARGUMENT','Unknown enrollment operation.');
    const success=await client.finishTotpEnrollment({secret,token});
    if(success)await client.listDevices();
    return {success};
  }finally{client.close();}
}

/** Password-verified MFA setup has its own cookie/store and never authenticates API or OAuth. */
export function createMfaEnrollment({
  db,time,ttl,encrypt,decrypt,mac,origin,secure,page,setCookie,getCookie,sameOrigin,withinRate,
  meshBaseUrl,tlsCa,adapter=meshEnrollment,identityAllowed=()=>true
}){
  if(typeof identityAllowed!=='function')throw new Error('Enrollment requires an identity authorization predicate.');
  const cookieName=secure?'__Host-abit_remote_enrollment':'abit_remote_enrollment';
  db.exec('CREATE TABLE IF NOT EXISTS auth_enrollments (eid TEXT PRIMARY KEY,token_hash TEXT UNIQUE NOT NULL,user_id TEXT UNIQUE NOT NULL,display_name TEXT NOT NULL,cookie_enc TEXT NOT NULL,return_to TEXT NOT NULL,expires_at INTEGER NOT NULL,secret_enc TEXT,attempts INTEGER NOT NULL DEFAULT 0);');
  // Interrupted enrollment is never replayed. A fresh password/TOTP login resolves upstream state.
  db.exec('DELETE FROM auth_enrollments;');
  const busyUsers=new Set();
  function cleanup(){db.prepare('DELETE FROM auth_enrollments WHERE expires_at<=?').run(time());}
  function current(req){
    const token=getCookie(req,cookieName);
    if(!token)return null;
    const row=db.prepare('SELECT * FROM auth_enrollments WHERE token_hash=?').get(sha(token));
    return row&&row.expires_at>time()&&identityAllowed(row.user_id)===true?row:null;
  }
  function clear(req,res,row){
    const value=row||current(req);
    if(value)db.prepare('DELETE FROM auth_enrollments WHERE eid=?').run(value.eid);
    setCookie(res,cookieName,'',0);
  }
  function loginUrl(row,complete=false){
    return '/login?returnTo='+encodeURIComponent(row?.return_to||'/')+(complete?'&setup=complete':'');
  }
  function csrf(req){const token=getCookie(req,cookieName);return token&&current(req)?mac('enrollment-csrf:'+token):null;}
  function validPost(req){return sameOrigin(req)&&equal(csrf(req),req.body?.csrf);}
  function errorPage(res,status,message){
    return res.status(status).type('html').send(page('Authenticator setup', '<p role="alert">'+escape(message)+'</p><p><a href="/login">Sign in again</a></p>'));
  }
  async function locked(row,work){
    if(busyUsers.has(row.user_id))throw fault('ENROLLMENT_BUSY','Authenticator setup is already being verified.');
    busyUsers.add(row.user_id);
    try{return await work();}finally{busyUsers.delete(row.user_id);}
  }
  function stateCookie(row){return decrypt(row.cookie_enc,'enrollment:'+row.eid+':'+row.user_id);}
  function secret(row){return row.secret_enc?decrypt(row.secret_enc,'enrollment-secret:'+row.eid+':'+row.user_id):null;}
  function validateChallenge(value){
    if(typeof value?.secret!=='string'||!/^[A-Z2-7]{16,128}$/.test(value.secret))throw fault('ENROLLMENT_UNAVAILABLE','Authenticator setup is unavailable.');
    return value.secret;
  }
  async function challenge(row){
    if(row.secret_enc)return secret(row);
    const result=await adapter({operation:'begin',baseUrl:meshBaseUrl,cookie:stateCookie(row),tlsCa,userId:row.user_id});
    const value=validateChallenge(result);
    const changed=db.prepare('UPDATE auth_enrollments SET secret_enc=? WHERE eid=? AND expires_at>?').run(encrypt(value,'enrollment-secret:'+row.eid+':'+row.user_id),row.eid,time());
    if(changed.changes!==1)throw fault('ENROLLMENT_EXPIRED','Authenticator setup expired.');
    return value;
  }
  function render(req,res,row,key,message='',status=200){
    // The secret is returned only to this password-verified setup page, never an API/tool response.
    const grouped=key.match(/.{1,4}/g).join(' ');
    const uri='otpauth://totp/'+encodeURIComponent('ABiT Remote:'+row.display_name)+'?secret='+encodeURIComponent(key)+'&issuer='+encodeURIComponent('ABiT Remote');
    const token=csrf(req);
    return res.status(status).type('html').send(page('Set up your authenticator',
      '<p>Account: <strong>'+escape(row.display_name)+'</strong></p><p>Add a time-based account in your authenticator app using this setup key. Keep the key private.</p>'+
      '<p><code data-sensitive="true" style="word-break:break-all">'+escape(grouped)+'</code></p>'+
      '<p><a href="'+escape(uri)+'" rel="noreferrer">Open a compatible authenticator</a></p>'+
      (message?'<p class="error" role="alert">'+escape(message)+'</p>':'')+
      '<form method="post" action="/mfa/setup"><input type="hidden" name="csrf" value="'+escape(token)+'">'+
      '<label for="verification">Current six-digit code</label><input id="verification" name="token" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" minlength="6" maxlength="6" required>'+
      '<button type="submit">Verify authenticator</button></form><p>You will sign in again with your password and verification code after setup.</p>'+
      '<form method="post" action="/mfa/cancel"><input type="hidden" name="csrf" value="'+escape(token)+'"><button type="submit">Cancel setup</button></form>'));
  }
  function begin(req,res,result,returnTo){
    if(identityAllowed(result?.identity?._id)!==true)return errorPage(res,403,'Authenticator setup is unavailable for this account.');
    cleanup();
    if(busyUsers.has(result.identity._id))return errorPage(res,409,'Authenticator setup for this account is already being verified. Finish that attempt before signing in again.');
    const previous=current(req);
    if(previous&&busyUsers.has(previous.user_id))return errorPage(res,409,'Authenticator verification is in progress. Finish that attempt before switching accounts.');
    if(previous)db.prepare('DELETE FROM auth_enrollments WHERE eid=?').run(previous.eid);
    db.prepare('DELETE FROM auth_enrollments WHERE user_id=?').run(result.identity._id);
    const eid=randomUUID(),token=randomBytes(32).toString('base64url'),identity=result.identity;
    db.prepare('INSERT INTO auth_enrollments(eid,token_hash,user_id,display_name,cookie_enc,return_to,expires_at) VALUES (?,?,?,?,?,?,?)').run(
      eid,sha(token),identity._id,String(identity.name||identity._id).slice(0,256),
      encrypt(result.cookie,'enrollment:'+eid+':'+identity._id),returnTo,time()+ttl
    );
    setCookie(res,cookieName,token,ttl);
    return res.redirect(303,'/mfa/setup');
  }
  function install(router){
    router.get('/mfa/setup',async(req,res)=>{
      cleanup();const row=current(req);
      if(!row)return res.redirect(303,'/login');
      try{return await locked(row,async()=>render(req,res,row,await challenge(row)));}
      catch(error){
        if(error.code==='ENROLLMENT_BUSY')return errorPage(res,409,'Authenticator setup is already being verified.');
        clear(req,res,row);
        if(error.code==='MFA_ALREADY_CONFIGURED')return res.redirect(303,loginUrl(row,true));
        return errorPage(res,502,'Authenticator setup could not be prepared. Sign in again to continue.');
      }
    });
    router.post('/mfa/setup',async(req,res)=>{
      const row=current(req);
      if(!row||!validPost(req))return errorPage(res,403,'Setup expired or came from another origin. Sign in again.');
      if(!withinRate(req,'mfa',30))return errorPage(res,429,'Please wait before trying another verification code.');
      const value=secret(row);
      if(!value)return errorPage(res,409,'Open the authenticator setup page first.');
      if(typeof req.body?.token!=='string'||!/^[0-9]{6}$/.test(req.body.token))return render(req,res,row,value,'Enter the current six-digit verification code.',400);
      try{return await locked(row,async()=>{
        const fresh=current(req);
        if(!fresh||fresh.eid!==row.eid)throw fault('ENROLLMENT_EXPIRED','Setup expired.');
        if(fresh.attempts>=5){clear(req,res,row);return errorPage(res,429,'Too many verification attempts. Sign in again.');}
        db.prepare('UPDATE auth_enrollments SET attempts=attempts+1 WHERE eid=?').run(row.eid);
        const result=await adapter({operation:'verify',baseUrl:meshBaseUrl,cookie:stateCookie(row),tlsCa,userId:row.user_id,secret:value,token:req.body.token});
        delete req.body.token;
        if(result?.success!==true){
          if(fresh.attempts+1>=5){clear(req,res,row);return errorPage(res,429,'Too many verification attempts. Sign in again.');}
          return render(req,res,row,value,'That code was not accepted. Enter the current code from your authenticator.',401);
        }
        clear(req,res,row);
        return res.redirect(303,loginUrl(row,true));
      });}catch(error){
        delete req.body.token;
        if(error.code==='ENROLLMENT_BUSY')return errorPage(res,409,'Authenticator setup is already being verified.');
        clear(req,res,row);
        if(error.code==='MFA_ALREADY_CONFIGURED')return res.redirect(303,loginUrl(row,true));
        return errorPage(res,502,'Setup status could not be confirmed. Sign in again using the authenticator you configured.');
      }
    });
    router.post('/mfa/cancel',(req,res)=>{
      const row=current(req);
      if(!row||!validPost(req))return errorPage(res,403,'Setup expired or came from another origin.');
      if(busyUsers.has(row.user_id))return errorPage(res,409,'Authenticator verification is in progress.');
      clear(req,res,row);return res.redirect(303,loginUrl(row));
    });
  }
  return {begin,install,clear,cleanup,currentUserId:req=>current(req)?.user_id||null,close(){db.exec('DELETE FROM auth_enrollments;');busyUsers.clear();}};
}
