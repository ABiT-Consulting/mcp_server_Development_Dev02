/**
 * Initialize the existing hub's private pairing registry. No device, service,
 * network route or account is created. Preview is the default.
 */
import { existsSync, lstatSync, readFileSync, openSync, writeFileSync, fsyncSync, closeSync, linkSync, unlinkSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { createRemoteAuth } from '../src/abit-remote-auth.mjs';
import { prepareDevicePairingRegistry } from '../src/abit-device-pairing.mjs';
import { ensurePrivateDirectory } from '../src/abit-private-runtime.mjs';
import { WINDOWS_NODE_ARCHIVE, WINDOWS_NODE_PIN, readWindowsNodeArchive } from '../src/abit-device-pairing-release.mjs';
import { assertPrivateMeshDirectory, validateMeshConfiguration } from './abit-mesh-start.mjs';

const samePath = (a, b) => process.platform === 'win32' ? path.resolve(a).toLowerCase() === path.resolve(b).toLowerCase() : path.resolve(a) === path.resolve(b);
function fail() { throw new Error('Use the private reviewed Mesh config.json with Google sign-in and its canonical gateway/auth.sqlite admission path.'); }
function prepareNodeArchive(source,dataPath,write) {
  const bytes=readWindowsNodeArchive(source),destination=path.join(dataPath,WINDOWS_NODE_ARCHIVE.filename);
  const existing=lstatSync(destination,{throwIfNoEntry:false});
  if(existing)readWindowsNodeArchive(destination);
  let written=false,available=Boolean(existing);
  if(write&&!existing){
    const temporary=path.join(dataPath,'.node-archive-'+randomUUID()+'.tmp');
    let fd;
    try{
      fd=openSync(temporary,'wx',0o600);writeFileSync(fd,bytes);fsyncSync(fd);closeSync(fd);fd=undefined;
      try{linkSync(temporary,destination);written=true;available=true;}
      catch(error){if(error.code!=='EEXIST')throw error;readWindowsNodeArchive(destination);available=true;}
      readWindowsNodeArchive(destination);
    }finally{if(fd!==undefined)closeSync(fd);if(existsSync(temporary))unlinkSync(temporary);}
  }
  return {path:destination,size:bytes.length,sha256:WINDOWS_NODE_PIN.sha256,sourceUrl:WINDOWS_NODE_PIN.url,available,written};
}
export function preparePairingState({configPath,write=false,nodeArchive}={}) {
  if (typeof configPath !== 'string' || typeof write !== 'boolean' || !path.isAbsolute(configPath) || path.basename(configPath) !== 'config.json' ||
      (nodeArchive!==undefined&&(typeof nodeArchive!=='string'||!path.isAbsolute(nodeArchive)))) fail();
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
  // Only a local copy of the exact published Node artifact is accepted. This helper
  // downloads no URL and never replaces an existing different cached artifact.
  const archive=nodeArchive===undefined?undefined:prepareNodeArchive(nodeArchive,dataPath,write);
  if (!write) return {valid:true,writesPerformed:false,activation:'not-performed',databasePath,publicUrl:details.publicUrl,nodeArchive:archive};
  ensurePrivateDirectory(runtime);
  const auth=createRemoteAuth({dbPath:databasePath,keyFile:path.join(runtime,'auth.key'),publicUrl:details.publicUrl,meshBaseUrl:'http://127.0.0.1:'+details.meshPort+'/console/'});
  auth.close();
  const db=new DatabaseSync(databasePath);
  try { db.exec('PRAGMA busy_timeout=5000;');prepareDevicePairingRegistry(db); } finally { db.close(); }
  ensurePrivateDirectory(runtime);
  return {valid:true,writesPerformed:true,activation:'not-performed',databasePath,publicUrl:details.publicUrl,nodeArchive:archive};
}
if (process.argv[1] && import.meta.url===pathToFileURL(path.resolve(process.argv[1])).href) {
  try {
    let configPath,nodeArchive,write=false,help=false;
    const args=process.argv.slice(2);
    for(let i=0;i<args.length;i++){
      if(args[i]==='--config' && args[i+1] && !args[i+1].startsWith('--'))configPath=args[++i];
      else if(args[i]==='--node-archive' && args[i+1] && !args[i+1].startsWith('--'))nodeArchive=args[++i];
      else if(args[i]==='--write')write=true;
      else if(args[i]==='--help')help=true;
      else fail();
    }
    if(help)console.log('Usage: node scripts/abit-device-pairing-prepare.mjs --config /absolute/private/config.json [--node-archive /absolute/official-node.zip] [--write]\nPreview only unless --write is passed. Optional Node archive must match the fixed official hash and size. Preserves existing auth keys and records. Does not enable configuration or start services.');
    else console.log(JSON.stringify(preparePairingState({configPath,write,nodeArchive})));
  } catch { console.error(JSON.stringify({error:{code:'PAIRING_STATE_PREPARE_FAILED',message:'Private pairing state was not prepared. Check the reviewed configuration, original auth key, private permissions and registry before continuing.'}}));process.exitCode=1; }
}
