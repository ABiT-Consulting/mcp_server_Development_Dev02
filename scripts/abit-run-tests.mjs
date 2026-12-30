import {spawnSync} from 'node:child_process';
import {readdirSync} from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
const root=path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const native=process.argv.includes('--native');
if(process.argv.slice(2).some(arg=>arg!=='--native'))throw new Error('Only --native is supported');
const files=native?['tests/abit-full-integration.test.mjs']:readdirSync(path.join(root,'tests')).filter(name=>/^abit-.*\.test\.mjs$/.test(name)).sort().map(name=>'tests/'+name);
const result=spawnSync(process.execPath,['--test','--test-concurrency=1',...files],{
  cwd:root,stdio:'inherit',env:{...process.env,ABIT_RUN_NATIVE_INTEGRATION:native?'1':'0'}
});
if(result.error)throw result.error;
process.exitCode=result.status??1;
