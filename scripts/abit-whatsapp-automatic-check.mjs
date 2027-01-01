import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {chatGPTHandoff} from '../src/abit-whatsapp-handoff.mjs';
import {automaticReview} from '../src/abit-whatsapp-submit.mjs';
const runtimeDirectory=mkdtempSync(join(tmpdir(),'wa-synthetic-'));
try{
  const review=await automaticReview(chatGPTHandoff({runtimeDirectory}),
    'How do I refresh a web page in Chrome on Windows?',new AbortController().signal);
  if(review.kind!=='draft'||!review.text)throw Error('Expected synthetic draft');
  console.log('ChatGPT login, synthetic request, request ID and imported draft verified. No send.');
}finally{rmSync(runtimeDirectory,{recursive:true,force:true});}

// Optional local replay of a single operator-supplied preview. No ERP or outbound adapter.
const captured=process.env.ABIT_WA_CAPTURE_CHECK==='1';
if(captured||process.env.ABIT_WA_PREVIEW_CHECK==='1'){
  const {openSync,readFileSync,closeSync,fstatSync,constants,unlinkSync}=await import('node:fs');
  const path=captured?'.runtime/wa-capture-once.txt':'.runtime/wa-preview-once.txt';
  const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW);
  try{
    const st=fstatSync(fd);
    if(!st.isFile()||st.uid!==process.getuid()||st.nlink!==1||(st.mode&0o077)||st.size>512||!st.size||
       Math.abs(Date.now()-st.mtimeMs)>300000)throw Error('Expected fresh private preview');
    const text=readFileSync(fd,'utf8').trim();
    unlinkSync(path);
    if(!text||/[\r\n]/.test(text))throw Error('Expected a single preview');
    const dir=mkdtempSync(join(tmpdir(),'wa-preview-'));
    try{
      const review=await automaticReview(chatGPTHandoff({runtimeDirectory:dir}),text,new AbortController().signal);
      console.log(captured?'Attended capture. Decision:':'Operator preview only. Decision:',review.kind,'Draft characters:',review.text?.length||0,'No send or ERP.');
    }finally{rmSync(dir,{recursive:true,force:true});}
  }finally{closeSync(fd);}
}
