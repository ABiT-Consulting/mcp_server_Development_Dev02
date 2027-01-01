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
