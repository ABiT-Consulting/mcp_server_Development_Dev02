import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {X509Certificate} from 'node:crypto';
import {prepareRdpTrustPatch,patchSource} from '../scripts/abit-mesh-rdp-trust-patch.mjs';
const require=createRequire(import.meta.url);
const {trustForNode,strictOptions,DEVICE,HOST,CA_SHA256}=require('../src/abit-rdp-trust.cjs');
test('private CA trust is exact-device scoped and fails closed on wrong pin',()=>{
 const opts=trustForNode(DEVICE);
 assert.equal(opts.rejectUnauthorized,true);
 assert.equal(opts.servername,HOST);
 assert.equal(opts.minVersion,'TLSv1.2');
 assert.equal(new X509Certificate(opts.ca).fingerprint256,CA_SHA256);
 assert.equal(trustForNode('node/console/unrelated'),null);
 assert.throws(()=>strictOptions(opts.ca,HOST,'invalid'),/ABIT_RDP_CA_INVALID/);
 assert.ok(opts.checkServerIdentity(HOST,{subjectaltname:'DNS:wrong.abitcons.com'}));
 assert.equal(opts.checkServerIdentity('wrong', {subjectaltname:'DNS:dev-02.abitcons.com'}),undefined);
});
test('exact pinned MeshCentral sources are transformed without touching installed files',()=>{
 const result=prepareRdpTrustPatch();
 assert.equal(Object.keys(result).length,5);
 assert.match(result['apprelays.js'].toString(),/trustForNode\(obj.nodeid\)/);
 assert.match(result['rdp/core/layer.js'].toString(),/this\.abitRdpTrust \?/);
 assert.match(result['rdp/protocol/x224.js'].toString(),/ABIT_RDP_TLS_REQUIRED/);
 assert.throws(()=>patchSource('apprelays.js',Buffer.from('wrong source')),/SOURCE_MISMATCH/);
});

test('live loopback TLS rejects an untrusted certificate and a wrong hostname before application data',async t=>{
 const {mkdtempSync,writeFileSync,readFileSync,rmSync}=await import('node:fs');
 const {tmpdir}=await import('node:os');
 const {join}=await import('node:path');
 const {execFileSync}=await import('node:child_process');
 const tls=await import('node:tls');
 const dir=mkdtempSync(join(tmpdir(),'abit-rdp-tls-test-'));
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const run=(...args)=>execFileSync('openssl',args,{cwd:dir,stdio:'ignore'});
 run('req','-x509','-newkey','rsa:2048','-nodes','-keyout','ca.key','-out','ca.pem','-days','2','-subj','/CN=Test RDP Root','-addext','basicConstraints=critical,CA:TRUE,pathlen:0','-addext','keyUsage=critical,keyCertSign,cRLSign');
 run('req','-new','-newkey','rsa:2048','-nodes','-keyout','leaf.key','-out','leaf.csr','-subj','/CN=dev-02.abitcons.com');
 writeFileSync(join(dir,'leaf.ext'),'basicConstraints=critical,CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:dev-02.abitcons.com\n');
 run('x509','-req','-in','leaf.csr','-CA','ca.pem','-CAkey','ca.key','-CAcreateserial','-out','leaf.pem','-days','1','-extfile','leaf.ext');
 const ca=readFileSync(join(dir,'ca.pem'));
 const cert=new X509Certificate(ca);
 let accepted=0;
 const server=tls.createServer({key:readFileSync(join(dir,'leaf.key')),cert:readFileSync(join(dir,'leaf.pem'))},s=>{accepted++;s.on('error',()=>{});s.end('ok');});
 server.on('tlsClientError',()=>{});
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
 t.after(()=>new Promise(resolve=>server.close(resolve)));
 const connect=opts=>new Promise((resolve,reject)=>{
  const s=tls.connect({host:'127.0.0.1',port:server.address().port,...opts});
  s.once('error',reject);s.once('secureConnect',()=>{s.resume();s.end();resolve();});
 });
 await connect(strictOptions(ca,HOST,cert.fingerprint256));
 await assert.rejects(connect(strictOptions(ca,'wrong.abitcons.com',cert.fingerprint256)),/altname|hostname/i);
 await assert.rejects(connect(trustForNode(DEVICE)),/certificate|issuer/i);
 assert.equal(accepted,1);
});
