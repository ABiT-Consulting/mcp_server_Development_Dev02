// Authorization policy only. The caller must validate the ERP OAuth proof with
// the configured issuer and client, and fetch canonical current User metadata
// through a dedicated least-privilege verifier. Never accept browser claims.
const issuer = 'https://erp.abit.ai';
const validUser = v => typeof v === 'string' && v.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v) && v === v.toLowerCase();
const denied = () => Object.assign(new Error('Staff authorization denied'),{code:'STAFF_DENIED',status:403});
const unavailable = () => Object.assign(new Error('Staff verification unavailable'),{code:'STAFF_UNAVAILABLE',status:503});
export function createStaffEligibility({clientId,approvedUsers,readUser}={}){
  if(typeof clientId!=='string'||!clientId||!Array.isArray(approvedUsers)||!approvedUsers.length||approvedUsers.some(v=>!validUser(v))||new Set(approvedUsers).size!==approvedUsers.length||typeof readUser!=='function') throw new Error('Invalid staff eligibility configuration');
  const approved=new Set(approvedUsers);
  // No access cache: revocation and directory outages fail closed before each use.
  async function authorize(verified){
    if(!verified||verified.issuer!==issuer||verified.clientId!==clientId||verified.active!==true||!validUser(verified.user)||!approved.has(verified.user))throw denied();
    let record;
    try{record=await readUser(verified.user);}catch{throw unavailable();}
    if(!record||record.name!==verified.user||record.enabled!==1||record.user_type!=='System User')throw denied();
    return Object.freeze({user:record.name,scope:'attended-only'});
  }
  return Object.freeze({authorize});
}
