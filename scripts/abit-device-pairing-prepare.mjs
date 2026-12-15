/**
 * Initialize the existing hub's private pairing registry. No device, service,
 * network route or account is created. Preview is the default.
 */
import { existsSync, lstatSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { createRemoteAuth } from '../src/abit-remote-auth.mjs';
import { prepareDevicePairingRegistry } from '../src/abit-device-pairing.mjs';
import { ensurePrivateDirectory } from '../src/abit-private-runtime.mjs';
import { assertPrivateMeshDirectory, validateMeshConfiguration } from './abit-mesh-start.mjs';

const samePath = (a, b) => process.platform === 'win32' ? path.resolve(a).toLowerCase() === path.resolve(b).toLowerCase() : path.resolve(a) === path.resolve(b);
function fail() { throw new Error('Use the private reviewed Mesh config.json with Google sign-in and its canonical gateway/auth.sqlite admission path.'); }
export function preparePairingState({configPath,write=false}={}) {
  if (typeof configPath !== 'string' || typeof write !== 'boolean' || !path.isAbsolute(configPath) || path.basename(configPath) !== 'config.json') fail();
  const filename=path.resolve(configPath), dataPath=path.dirname(filename);
  if (!existsSync(filename)) fail();
  const stat=lstatSync(filename);
  if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 1048576) fail();
  assertPrivateMeshDirectory(dataPath);
  const config=JSON.parse(readFileSync(filename,'utf8'));
  const details=validateMeshConfiguration(config,dataPath);
  const settings=Object.fromEntries(Object.entries(config.settings||{}).map(([key,value])=>[key.toLowerCase(),value]));
  const runtime=path.join(dataPath,'gateway'),databasePath=path.join(runtime,'auth.sqlite');
  if (!details.googleOidc || typeof settings.abitdeviceadmissiondatabase !== 'string' || !samePath(settings.abitdeviceadmissiondatabase,databasePath)) fail();
  if (!write) return {valid:true,writesPerformed:false,activation:'not-performed',databasePath,publicUrl:details.publicUrl};
  ensurePrivateDirectory(runtime);
  const auth=createRemoteAuth({dbPath:databasePath,keyFile:path.join(runtime,'auth.key'),publicUrl:details.publicUrl,meshBaseUrl:'http://127.0.0.1:'+details.meshPort+'/console/'});
  auth.close();
  const db=new DatabaseSync(databasePath);
  try { db.exec('PRAGMA busy_timeout=5000;');prepareDevicePairingRegistry(db); } finally { db.close(); }
  ensurePrivateDirectory(runtime);
  return {valid:true,writesPerformed:true,activation:'not-performed',databasePath,publicUrl:details.publicUrl};
}
if (process.argv[1] && import.meta.url===pathToFileURL(path.resolve(process.argv[1])).href) {
  try {
    let configPath,write=false,help=false;
    const args=process.argv.slice(2);
    for(let i=0;i<args.length;i++){
      if(args[i]==='--config' && args[i+1] && !args[i+1].startsWith('--'))configPath=args[++i];
      else if(args[i]==='--write')write=true;
      else if(args[i]==='--help')help=true;
      else fail();
    }
    if(help)console.log('Usage: node scripts/abit-device-pairing-prepare.mjs --config /absolute/private/config.json [--write]\nPreview only unless --write is passed. Preserves existing auth keys and records. Does not enable configuration or start services.');
    else console.log(JSON.stringify(preparePairingState({configPath,write})));
  } catch { console.error(JSON.stringify({error:{code:'PAIRING_STATE_PREPARE_FAILED',message:'Private pairing state was not prepared. Check the reviewed configuration, original auth key, private permissions and registry before continuing.'}}));process.exitCode=1; }
}
