// Dedicated ERP verifier for native pairing. No AD identity or inherited group membership.
import {createHash} from 'node:crypto';
import {readFileSync,lstatSync,realpathSync} from 'node:fs';
import path from 'node:path';
import {createErpStaffProvider} from './abit-erp-staff-auth.mjs';

export function pairingProfile(file){
  const st=lstatSync(file);
  if(!st.isFile()||st.nlink!==1||realpathSync(file)!==file||st.uid!==process.getuid()||(st.mode&0o077)||st.size>16384)
    throw Error('Invalid ERP profile');
  const config=JSON.parse(readFileSync(file,'utf8'));
  if(config.schema!==1||Object.keys(config).some(k=>!['schema','clientId','clientSecret','approvedUsers'].includes(k)))
    throw Error('Unsupported ERP profile');
  return config;
}

export async function verifyPairingUser(provider,email,password){
  const {proof,tokens}=await provider.passwordLogin(email,password);
  try{
    if(proof?.user!==email||proof.attended!==true||!(proof.expiresAt>Date.now())||
       typeof proof.created!=='string'||!/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d{1,6})?$/.test(proof.created))
      throw Error('ERP identity unavailable');
    // Recreating an email address must not inherit another user's devices.
    const key=createHash('sha256').update(JSON.stringify(['https://erp.abit.ai',email,proof.created])).digest('hex');
    return {abitImmutableId:'~erp:'+key,userPrincipalName:email,samAccountName:'erp-'+key.slice(0,24),
      displayName:email,memberOf:[]};
  }finally{await provider.revoke(tokens);}
}

export async function authenticateErpPairing({email,password,databasePath,upnSuffix}){
  if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||email!==email.toLowerCase()||
     email.endsWith('@'+upnSuffix.toLowerCase())||!password||password.length>4096)throw Error('Invalid ERP account');
  const profile=pairingProfile(path.join(path.dirname(databasePath),'staff-oauth.json'));
  const provider=createErpStaffProvider({...profile,publicUrl:'https://mcp.abit.ai',pairingIdentity:true});
  return verifyPairingUser(provider,email,password);
}
