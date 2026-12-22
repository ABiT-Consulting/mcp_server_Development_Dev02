import { createHash } from 'node:crypto';
import { readFileSync, lstatSync } from 'node:fs';
import { resolve, dirname } from 'node:path';
import { createRequire } from 'node:module';
import { Script } from 'node:vm';
const require=createRequire(import.meta.url);
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
export const sources=Object.freeze({
 'apprelays.js':'10d40f890242afa23dcfcedb96d269dc262fa56c0e49a5fc2a9369c4292649c3',
 'rdp/core/layer.js':'45977d0ca0cc9e5c05af38ab26da63ac5c1ce9c88f0c187b324a84abf86bc017',
 'rdp/protocol/rdp.js':'afee71f111458ec2e0d336ea85163b5ef65998f2c9b7ed9e9004b23ae3a41d12',
 'rdp/protocol/x224.js':'1a99068ce50b0e3e8992013d446703b7387eb44409d2075c965eda89b1928f39'
});
export function patchSource(name,bytes) {
 if(!Object.hasOwn(sources,name)||sha(bytes)!==sources[name])throw new Error('ABIT_RDP_PATCH_SOURCE_MISMATCH');
 let source=Buffer.from(bytes).toString('utf8');
 const nl=source.includes('\r\n')?'\r\n':'\n';
 function replace(before,after) {
  before=before.replaceAll('\n',nl);after=after.replaceAll('\n',nl);
  const i=source.indexOf(before);
  if(i<0||source.indexOf(before,i+before.length)>=0)throw new Error('ABIT_RDP_PATCH_ANCHOR_MISMATCH');
  source=source.slice(0,i)+after+source.slice(i+before.length);
 }
 switch(name){
 case 'apprelays.js':
  replace("            rdpClient = require('./rdp').createClient(args).on('connect', function () {",
          "            args.abitRdpTrust = require('./abit-rdp-trust.cjs').trustForNode(obj.nodeid);\n            rdpClient = require('./rdp').createClient(args).on('connect', function () {");
  break;
 case 'rdp/protocol/rdp.js':
  replace("    this.bufferLayer = new layer.BufferLayer(new net.Socket());","    this.bufferLayer = new layer.BufferLayer(new net.Socket());\n    this.bufferLayer.abitRdpTrust = config.abitRdpTrust || null;");
  break;
 case 'rdp/core/layer.js':
  replace("this.secureSocket = tls.connect({\n\t\tsocket: this.socket,\n\t\tsecureContext: tls.createSecureContext(),\n\t\tisServer: false,\n\t\trequestCert: false,\n\t\trejectUnauthorized: false\n\t}, (err) => {",
    "var options = this.abitRdpTrust ? Object.assign({socket: this.socket, isServer: false, requestCert: false}, this.abitRdpTrust) : {socket: this.socket, secureContext: tls.createSecureContext(), isServer: false, requestCert: false, rejectUnauthorized: false};\n\tthis.secureSocket = tls.connect(options, (err) => {");
  break;
 case 'rdp/protocol/x224.js':
  replace("    if ([Protocols.PROTOCOL_HYBRID_EX].indexOf(this.selectedProtocol) !== -1) {",
   "    if (this.config.abitRdpTrust && this.selectedProtocol !== Protocols.PROTOCOL_SSL && this.selectedProtocol !== Protocols.PROTOCOL_HYBRID) {\n        this.emit('error', 'ABIT_RDP_TLS_REQUIRED');\n        this.close();\n        return;\n    }\n    if ([Protocols.PROTOCOL_HYBRID_EX].indexOf(this.selectedProtocol) !== -1) {");
  break;
 }
 new Script(source,{filename:name});
 return Buffer.from(source);
}
// Read-only candidate builder. The existing native-Mesh deployment lane must
// install all reviewed outputs as one release before restarting Mesh.
export function prepareRdpTrustPatch(meshRoot=dirname(require.resolve('meshcentral/package.json'))) {
 const meta=JSON.parse(readFileSync(resolve(meshRoot,'package.json'),'utf8'));
 if(meta.name!=='meshcentral'||meta.version!=='1.3.2')throw new Error('ABIT_RDP_PATCH_VERSION');
 const results={};
 for(const name of Object.keys(sources)){
  const p=resolve(meshRoot,name),st=lstatSync(p);
  if(!st.isFile()||st.isSymbolicLink())throw new Error('ABIT_RDP_PATCH_FILE');
  results[name]=patchSource(name,readFileSync(p));
 }
 results['abit-rdp-trust.cjs']=readFileSync(new URL('../src/abit-rdp-trust.cjs',import.meta.url));
 return results;
}
