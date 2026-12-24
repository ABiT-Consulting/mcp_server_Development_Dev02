import {MeshClient,loginMesh} from './abit-mesh-client.mjs';

// Manage this device group, its membership/devices, remote control, and remote commands.
// No site administration, agent-console, server-file or destructive uninstall grant.
export const INVITED_GROUP_RIGHTS = 1 | 2 | 4 | 8 | 131072;
const fault=(code,message)=>Object.assign(new Error(message),{code});
const usernamePattern=/^[a-z0-9][a-z0-9_.@-]{0,63}$/;
export function createMeshInvitationBackend({baseUrl,tlsCa,meshFactory,login=loginMesh}){
  const factory=meshFactory||((cookie)=>new MeshClient({baseUrl,cookie,tlsCa,timeoutMs:15000}));
  function validate(input){
    if(!usernamePattern.test(input.username||'')||typeof input.groupId!=='string'||!/^mesh\/[^/]*\/[^/]+$/.test(input.groupId)||input.groupId.length>512)throw fault('INVITATION_TARGET_INVALID','Invalid invited account or device group.');
    if(input.rights!==undefined&&input.rights!==INVITED_GROUP_RIGHTS)throw fault('INVITATION_RIGHTS_INVALID','Invitation privileges do not match the approved role.');
  }
  async function authority(client,input){
    validate(input);
    const identity=await client.connect();
    if(identity._id!==input.userId||identity.siteadmin!==4294967295)throw fault('SETUP_ADMIN_REQUIRED','A verified platform administrator must approve setup.');
    // userinfo alone is not proof that mandatory MFA is complete.
    await client.listDevices();
    const domain=identity._id.split('/')[1],userId='user/'+domain+'/'+input.username;
    if(input.groupId.split('/')[1]!==domain)throw fault('INVITATION_TARGET_INVALID','The account and device group must belong to the same domain.');
    const groups=await client.listGroups();
    if(!groups.some(group=>group._id===input.groupId&&group.mtype===2))throw fault('INVITATION_GROUP_UNAVAILABLE','The approved agent group is unavailable.');
    return {userId,identity};
  }
  async function available(client,userId){
    const users=await client.listAccounts();
    if(users.some(user=>user._id===userId))throw fault('INVITED_ACCOUNT_EXISTS','This account already exists. Use its normal sign-in or administrator recovery.');
  }
  return {
    async authorize(input){
      const client=factory(input.meshCookie);
      try{const {userId}=await authority(client,input);await available(client,userId);return {userId,rights:INVITED_GROUP_RIGHTS};}
      finally{client.close();}
    },
    async provision(input){
      const client=factory(input.meshCookie);
      try{
        const {userId}=await authority(client,input);
        await available(client,userId);
        if(typeof input.password!=='string'||input.password.length<12||input.password.length>128)throw fault('INVITATION_PASSWORD_INVALID','Use a password between 12 and 128 characters.');
        await client.createAccount({username:input.username,password:input.password,displayName:input.displayName,email:input.email});
        // New accounts must remain under mandatory MFA before receiving device rights.
        const pending=await login({baseUrl,username:input.username,password:input.password,tlsCa});
        if(pending.identity?._id!==userId||pending.enrollmentRequired!==true||(pending.identity.siteadmin||0)!==0||pending.identity.otpsecret===1||pending.identity.emailVerified===true)throw fault('INVITATION_MFA_REQUIRED','The new account could not be confirmed in mandatory authenticator setup.');
        if(Object.keys(pending.identity.links||{}).length!==0)throw fault('INVITATION_SCOPE_MISMATCH','The new account received unexpected permissions.');
        await client.addAccountToGroup({username:input.username,userId,groupId:input.groupId,rights:INVITED_GROUP_RIGHTS});
        const created=(await client.listAccounts()).find(user=>user._id===userId);
        if(!created||(created.siteadmin||0)!==0||created.emailVerified===true||Object.keys(created.links||{}).length!==1||created.links?.[input.groupId]?.rights!==INVITED_GROUP_RIGHTS)throw fault('INVITATION_SCOPE_MISMATCH','The new account permissions could not be confirmed.');
        return {userId};
      }finally{client.close();}
    }
  };
}
