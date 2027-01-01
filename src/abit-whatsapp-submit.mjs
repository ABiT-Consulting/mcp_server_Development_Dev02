import {spawn} from 'node:child_process';
import {mkdtemp,readFile,writeFile,rm} from 'node:fs/promises';
import {tmpdir,homedir} from 'node:os';
import {join} from 'node:path';
import {acceptDecision} from './abit-whatsapp-handoff.mjs';

const cli='/usr/local/bin/codex';
function run(args,cwd,signal,input=''){
  signal.throwIfAborted();
  return new Promise((resolve,reject)=>{
    const child=spawn(cli,args,{cwd,env:{HOME:homedir(),PATH:'/usr/local/bin:/usr/bin:/bin',LANG:'C.UTF-8'},
      shell:false,stdio:['pipe','pipe','pipe']});
    let stdout='',stderr='';
    const stop=()=>child.kill('SIGKILL');
    signal.addEventListener('abort',stop,{once:true});
    child.stdout.on('data',chunk=>{stdout=(stdout+chunk).slice(-4096);});
    child.stderr.on('data',chunk=>{stderr=(stderr+chunk).slice(-8192);});
    child.stdin.on('error',()=>{});
    child.on('error',()=>reject(Error('CLI_UNAVAILABLE')));
    child.on('close',code=>{
      signal.removeEventListener('abort',stop);
      if(signal.aborted)return reject(Error('REVIEW_CANCELLED'));
      if(code===0)return resolve(stdout+'\n'+stderr);
      const failure=/usage limit|quota|rate limit/i.test(stderr)?'LIMIT':
        /unauthorized|not logged in|sign in|401/i.test(stderr)?'LOGIN':
        /invalid schema|invalid_json_schema/i.test(stderr)?'SCHEMA':
        /unexpected argument|unknown feature|invalid value/i.test(stderr)?'OPTIONS':'EXEC';
      reject(Error('CHATGPT_'+failure+'_'+code));
    });
    child.stdin.end(input);
  });
}

// The provider receives just the prompt over stdin, never a dashboard or ERP credential.
export async function submitChatGPT(pending,parentSignal){
  const timeout=AbortSignal.timeout(90000);
  const signal=parentSignal?AbortSignal.any([parentSignal,timeout]):timeout;
  const cwd=await mkdtemp(join(tmpdir(),'abit-wa-review-'));
  try{
    const auth=await run(['login','status'],cwd,signal);
    if(!/Logged in using ChatGPT/i.test(auth))throw Error('CHATGPT_LOGIN_REQUIRED');
    const schema={type:'object',additionalProperties:false,required:['requestId','kind','text','subject'],
      properties:{requestId:{type:'string',enum:[pending.requestId]},
        kind:{type:'string',enum:['draft','task','escalate','ignore']},text:{type:'string'},subject:{type:'string'}}};
    const format=join(cwd,'schema.json'),out=join(cwd,'review.json');
    await writeFile(format,JSON.stringify(schema),{mode:0o600});
    await run(['exec','--ephemeral','--skip-git-repo-check','--ignore-user-config',
      '--sandbox','read-only','--web-search','disabled','--no-subagents','--no-read-memories',
      '--disable','shell_tool','--disable','unified_exec','--disable','apps','--disable','plugins',
      '--output-schema',format,'--output-last-message',out,'-'],cwd,signal,pending.prompt);
    signal.throwIfAborted();
    return await readFile(out,'utf8');
  }finally{await rm(cwd,{recursive:true,force:true});}
}

export async function automaticReview(prepare,text,signal,submit=submitChatGPT){
  signal.throwIfAborted();
  const pending=prepare(text);
  if(pending.kind==='escalate')return pending;
  const output=await submit(pending,signal);
  signal.throwIfAborted();
  return acceptDecision(pending,output);
}
