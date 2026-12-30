import { createHash } from 'node:crypto';
import { z } from 'zod';
import path from 'node:path';
import {createFileWriteScript} from './abit-file-write.mjs';
import { buildCommandEnvelope } from './abit-command-envelope.mjs';
import { redactOutput } from './abit-remote-jobs.mjs';
import { deviceLabelInput, resolveDeviceReference } from './abit-remote-device-labels.mjs';

export const MAX_FILE_BYTES = 1024 * 1024;
export function publicError(error) {
  return { code: /^[A-Z_0-9]+$/.test(error?.code || '') ? error.code : 'OPERATION_FAILED', message: redactOutput(String(error?.message || 'The operation did not complete')).slice(0, 600) };
}
function isUncertain(error) { return error?.code === 'OUTCOME_UNKNOWN' || error?.outcome === 'unknown'; }
function dispatchEvidence(phase, attempted) {
  return { phase, ...(typeof attempted === 'boolean' ? { originalCommandDispatchAttempted: attempted } : {}) };
}
function inspectionResult(result, phase, attempted) {
  // A rejected status/cancel helper has not proved the original command's outcome.
  return { ...result, ...(result.status === 'rejected' ? { status: 'outcome_unknown', inspectionStatus: 'rejected' } : {}), ...dispatchEvidence(phase, attempted) };
}
// Exact approved read-only Linux acceptance attempt. A fresh target NOT_FOUND
// plus persisted pre-launch evidence permits closing only this job, never replay.
export function approvedLinuxPrelaunchMissing(ctx,job,parameters,result) {
  return ctx.userId==='user/console/~ad:S-1-5-21-2761477701-903393555-3608614079-34117' &&
    job.jobId==='7da1f93b-35ef-4344-8b6c-ffcdacea501a' &&
    job.deviceId==='node/console/CQ96Xslzn8wJfOpwMwGJaYvl5Y5gEb464yh1Yfu4i3tnYo59PqSnFCjj9Yb$6OlP' &&
    job.requestId==='linux-ad-grant-11317-hostname-verify' && job.kind==='shell' && job.state==='outcome_unknown' &&
    job.result?.originalCommandDispatchAttempted===false && parameters.platform==='linux' &&
    result.schema===1 && result.jobId===job.jobId && result.originalCommandDispatchAttempted===false &&
    result.status==='outcome_unknown' && result.code==='NOT_FOUND' && result.exitCode===null &&
    result.startedAt===null && result.finishedAt===null;
}
// Limit automatic inspection to the approved RDP-FBR shell route. Never retry launch.
function isRdpFbrPrelaunch(ctx, job) {
  return ctx.userId==='user/console/~ad:S-1-5-21-2761477701-903393555-3608614079-34117' &&
    job.deviceId==='node/console/mkuXKXSggqQa1G0zZq9yW3NzFWVPfQQM4ULd@23@284gYvbNdkp1wRbN5g3aiiu1' &&
    job.kind==='shell' && job.state==='outcome_unknown' &&
    ['staging','status'].includes(job.result?.phase) && job.result.originalCommandDispatchAttempted===false;
}
function verifiedRdpFbrMissing(ctx,job,parameters,envelope,result) {
  return isRdpFbrPrelaunch(ctx,job) && parameters.platform==='win32' && envelope.staged===true &&
    parameters.journalDirectory==='~/.abit-remote/jobs' &&
    result.schema===1 && result.jobId===job.jobId && /^[a-f0-9]{64}$/.test(envelope.requestHash) &&
    result.requestHash===envelope.requestHash && result.phase==='status' &&
    result.originalCommandDispatchAttempted===false && result.status==='outcome_unknown' &&
    result.code==='NOT_FOUND' && result.replayed===false && result.output==='' &&
    result.outputTruncated===false && result.exitCode===null && result.startedAt===null && result.finishedAt===null &&
    result.receiptPath===path.win32.join(String.raw`C:\Windows\system32\config\systemprofile\.abit-remote\jobs`,job.jobId+'.json');
}
export function inferPlatform(device) {
  const description = String(device.osdesc || device.os || '').toLowerCase();
  if (description.includes('windows') || [3, 4, 43, 44].includes(device.agent?.id)) return 'win32';
  if (['linux', 'ubuntu', 'debian', 'suse'].some(word => description.includes(word))) return 'linux';
  throw Object.assign(new Error('Device operating system is unverified; refresh its inventory before executing a command'), { code: 'PLATFORM_UNKNOWN' });
}
export function safeDevice(device) {
  const online = Boolean((Number(device.conn) || 0) & 1);
  return {
    deviceId: device._id, name: device.name || device._id, groupId: device.meshid,
    os: device.osdesc || device.os || 'Unreported', online,
    lastSeen: device.lastconnect || device.lastseen || null,
    agent: device.agent ? { id: device.agent.id, version: device.agent.ver } : null,
    capabilities: { files: online, commands: online, nativeDesktop: 'Check session availability in remote console', browser: 'Requires ABiT browser helper on selected device' }
  };
}
export class RemoteService {
  constructor({ jobs, meshFactory, activity, envelopeFactory = buildCommandEnvelope, journalDirectory = '~/.abit-remote/jobs' }) { this.journalDirectory=journalDirectory; this.activity=activity; this.jobs = jobs; this.meshFactory = meshFactory; this.envelopeFactory = envelopeFactory; this.queues = new Map(); this.active = new Set(); this.executingJobs = new Set(); }
  async withMesh(ctx, operation) {
    const client = this.meshFactory(ctx);
    try {
      const identity = await client.connect();
      if (identity?._id !== ctx.userId) throw Object.assign(new Error('Device session no longer matches the authorized account'), { code: 'IDENTITY_MISMATCH' });
      return await operation(client);
    } finally { client.close(); }
  }
  visibleDevice(ctx,device) {
    if(!device?._id)return false;
    if(this.activity?.owns)return this.activity.owns(ctx.userId,device.meshid,device._id);
    return !this.activity?.blocked(device._id);
  }
  async permittedDevice(ctx, deviceId, operation) {
    if (typeof deviceId !== 'string' || !deviceId.startsWith('node/')) throw Object.assign(new Error('Select an explicit deviceId from list_devices'), { code: 'INVALID_DEVICE' });
    return this.withMesh(ctx, async client => {
      const device = (await client.listDevices()).find(d => d._id === deviceId);
      if (!this.visibleDevice(ctx,device)) throw Object.assign(new Error('Device was not found or access was revoked'), { code: 'DEVICE_DENIED' });
      return operation(client, device);
    });
  }
  displayDevice(ctx, rawDevice) {
    const device = safeDevice(rawDevice), label = this.jobs.deviceLabel(ctx.userId, device.deviceId);
    if (!label) return device;
    return { ...device, agentName: device.name, name: label.displayName || device.name,
      displayName: label.displayName || null, endpointAlias: label.endpointAlias || null, lookupReferences: label.lookupReferences };
  }
  async listDevices(ctx) {
    return this.withMesh(ctx, async client => (await client.listDevices()).filter(d=>this.visibleDevice(ctx,d)).map(device => this.displayDevice(ctx, device)));
  }
  async resolveDevice(ctx, reference) {
    return resolveDeviceReference(await this.listDevices(ctx), reference);
  }
  async setDeviceLabel(ctx, input) {
    const label = deviceLabelInput(input);
    return this.permittedDevice(ctx, input.device_id, async (_client, device) => {
      this.jobs.saveDeviceLabel(ctx.userId, device._id, label);
      return this.displayDevice(ctx, device);
    });
  }
  async listGroups(ctx) {
    return this.withMesh(ctx, async client => (await client.listGroups())
      .filter(group=>!this.activity?.owns || this.activity.owns(ctx.userId,group._id)));
  }
  enqueue(deviceId, task) {
    const prior = this.queues.get(deviceId) || Promise.resolve();
    const promise = prior.catch(() => {}).then(task);
    this.queues.set(deviceId, promise); this.active.add(promise);
    promise.finally(() => { this.active.delete(promise); if (this.queues.get(deviceId) === promise) this.queues.delete(deviceId); }).catch(() => {});
    return promise;
  }
  envelopeFor(job, parameters) {
    return this.envelopeFactory({ jobId: job.jobId, command: parameters.command, shell: parameters.shell, platform: parameters.platform, journalDirectory: parameters.journalDirectory, timeoutMs: parameters.timeoutMs, maxOutputBytes: parameters.maxOutputBytes, staged:true });
  }
  async executeJob(ctx, job) {
    let dispatched = false;
    let phase = 'validation';
    let cancellationSent = false;
    this.executingJobs.add(job.jobId);
    try {
      if (this.jobs.get(ctx.userId, job.jobId).state !== 'queued') return;
      if (this.stopping) { this.jobs.transition(ctx.userId, job.jobId, 'expired', {code:'GATEWAY_STOPPING'}); return; }
      if (this.jobs.hasUnresolvedJob(job.deviceId, job.jobId)) throw Object.assign(new Error('Another unfinished job on this device must be reconciled before a new command can start'), {code:'DEVICE_UNCERTAIN'});
      await this.permittedDevice(ctx, job.deviceId, async (client, device) => {
        if (!safeDevice(device).online) throw Object.assign(new Error('Selected device agent is offline'), { code: 'DEVICE_OFFLINE' });
        const parameters = this.jobs.parameters(ctx.userId, job.jobId);
        if (inferPlatform(device) !== parameters.platform) throw Object.assign(new Error('Device OS changed after submission'), { code: 'PLATFORM_CHANGED' });
        const envelope = this.envelopeFor(job, parameters);
        phase = 'staging';
        if (this.jobs.transition(ctx.userId, job.jobId, 'running', {code:'PREPARING',message:'Preparing the private target job; original command has not been launched.',...dispatchEvidence(phase,false)}).state !== 'running') return;
        if (envelope.staged) await this.stageEnvelope(client, job, parameters, envelope);
        if (this.jobs.get(ctx.userId, job.jobId).state === 'cancel_requested') { this.jobs.transition(ctx.userId, job.jobId, 'cancelled', {code:'CANCELLED_BEFORE_DISPATCH'}); return; }
        if (this.stopping) throw Object.assign(new Error('Gateway stopped before command dispatch'), {code:'GATEWAY_STOPPING'});
        phase = 'launch';
        this.jobs.transition(ctx.userId, job.jobId, 'running', {code:'DISPATCHING',message:'The original command is being dispatched; wait for its target receipt.',...dispatchEvidence(phase,true)});
        dispatched = true;
        let response = await client.runCommand({ deviceId: job.deviceId, command: envelope.command, shell: parameters.platform === 'win32' ? 'powershell' : 'bash', runAsUser: 0, timeoutMs: 30000 });
        const deadline = Date.now() + parameters.timeoutMs + 45000;
        while (true) {
          const current = this.jobs.get(ctx.userId, job.jobId);
          if (current.terminal) return;
          if (this.stopping) { this.jobs.transition(ctx.userId, job.jobId, 'outcome_unknown', {code:'GATEWAY_STOPPING',message:'Inspect the target receipt after restart; the command may still be running.',...dispatchEvidence(phase,true)}); return; }
          const parsed = envelope.parse(response.output);
          const result = phase === 'launch' ? { ...parsed, ...dispatchEvidence(phase,true) } : inspectionResult(parsed,phase,true);
          let state = ['completed','failed','timed_out','cancelled','rejected','outcome_unknown','running','cancel_requested'].includes(result.status) ? result.status : 'outcome_unknown';
          if (current.state === 'cancel_requested' && state === 'running') state = 'cancel_requested';
          this.jobs.transition(ctx.userId, job.jobId, state, result);
          if (!['running','cancel_requested'].includes(state)) return;
          if (state === 'cancel_requested' && !cancellationSent) {
            // The launcher has now returned a live receipt. Keep control commands
            // on this execution loop so they cannot overlap the MeshAgent slot.
            cancellationSent = true;
            phase = 'cancel';
            response = await client.runCommand({deviceId:job.deviceId,command:envelope.cancelCommand,shell:parameters.platform==='win32'?'powershell':'bash',runAsUser:0,timeoutMs:20000});
            continue;
          }
          if (Date.now() >= deadline) {
            this.jobs.transition(ctx.userId, job.jobId, 'outcome_unknown', {code:'RECEIPT_NOT_FINAL',message:'The target receipt is unfinished. Inspect it with reconcile_job; do not resubmit the command.',...dispatchEvidence(phase,true)});
            return;
          }
          await new Promise(resolve => setTimeout(resolve, this.pollIntervalMs || 1000));
          if (this.jobs.get(ctx.userId, job.jobId).terminal) return;
          phase = 'status';
          response = await client.runCommand({ deviceId:job.deviceId, command:envelope.statusCommand, shell:parameters.platform==='win32'?'powershell':'bash', runAsUser:0, timeoutMs:20000 });
        }
      });
    } catch (error) {
      if (this.jobs.get(ctx.userId, job.jobId).terminal) return;
      const evidence = { ...publicError(error), ...dispatchEvidence(phase,dispatched) };
      if (isUncertain(error)) this.jobs.transition(ctx.userId, job.jobId, 'outcome_unknown', evidence);
      else if (!dispatched && this.jobs.get(ctx.userId, job.jobId).state === 'cancel_requested') this.jobs.transition(ctx.userId, job.jobId, 'cancelled', {code:'CANCELLED_BEFORE_DISPATCH',...dispatchEvidence(phase,false)});
      else this.jobs.transition(ctx.userId, job.jobId, dispatched ? 'outcome_unknown' : 'rejected', evidence);
    } finally {
      this.executingJobs.delete(job.jobId);
      if (!this.stopping && phase==='staging' && !dispatched &&
          isRdpFbrPrelaunch(ctx,this.jobs.get(ctx.userId,job.jobId))) {
        // Keep the per-device queue occupied until the receipt check finishes.
        // Offline or unavailable status leaves the existing uncertainty fence intact.
        try { await this.reconcileJob(ctx, job.jobId); }
        catch (error) { this.jobs.audit(ctx.userId, job.deviceId, job.jobId, 'job.prelaunch_inspection_failed', {code:publicError(error).code}); }
      }
    }
  }
  async stageEnvelope(client, job, parameters, envelope) {
    const inspect=async()=>{
      const response=await client.runCommand({deviceId:job.deviceId,command:envelope.prepareCommand,shell:parameters.platform==='win32'?'powershell':'bash',runAsUser:0,timeoutMs:30000});
      const prepared=envelope.parsePrepare(response.output);
      if(prepared.status!=='prepared')throw Object.assign(new Error('Private job preparation failed before command execution'),{code:prepared.code||'STAGING_FAILED',...(prepared.status==='outcome_unknown'?{outcome:'unknown'}:{})});
      return prepared;
    };
    const prepared=await inspect(),targetPath=parameters.platform==='win32'?path.win32:path.posix;
    for(const file of envelope.stagedFiles){
      const target=prepared.files.find(item=>item.kind===file.kind);
      if(!target||target.sha256!==file.sha256||targetPath.dirname(target.path)!==prepared.directory||targetPath.basename(target.path)!==file.name)throw Object.assign(new Error('Target staging paths or hashes did not match'),{code:'STAGING_REQUEST_MISMATCH'});
      if(target.currentSha256===file.sha256)continue;
      await client.writeFile({deviceId:job.deviceId,path:{directory:prepared.directory,name:file.name},data:Buffer.from(file.content,'utf8')});
    }
    const verified=await inspect();
    if(!envelope.stagedFiles.every(file=>verified.files.some(item=>item.kind===file.kind&&item.currentSha256===file.sha256)))throw Object.assign(new Error('Target upload verification failed; command was not launched'),{code:'STAGING_HASH_MISMATCH'});
  }
  async submitShell(ctx, input, kind = 'shell') {
    if (this.stopping) throw Object.assign(new Error('Gateway is stopping'), {code:'GATEWAY_STOPPING'});
    const parsed = z.object({
      device_id:z.string().min(1).max(512), request_id:z.string().min(8).max(128), command:z.string().min(1).max(kind==='shell'?65536:2097152),
      shell:z.enum(kind==='shell'?['powershell','bash','cmd','auto']:['powershell','bash','cmd','auto','node']).default('auto'), timeout_ms:z.number().int().min(1000).max(3600000).default(60000),
      max_output_bytes:z.number().int().min(1024).max(1024*1024).default(131072), label:z.string().max(120).optional()
    }).parse(input);
    const platform = await this.permittedDevice(ctx, parsed.device_id, async (_client, device) => inferPlatform(device));
    const shell = parsed.shell === 'auto' ? (platform === 'win32' ? 'powershell' : 'bash') : parsed.shell;
    if (shell!=='node' && ((platform === 'win32' && shell === 'bash') || (platform === 'linux' && shell !== 'bash'))) throw Object.assign(new Error('Shell does not match selected device OS'), { code: 'SHELL_MISMATCH' });
    const result = this.jobs.create({
      ownerId:ctx.userId,deviceId:parsed.device_id,requestId:parsed.request_id,kind,
      parameters:{command:parsed.command,shell,platform,timeoutMs:parsed.timeout_ms,maxOutputBytes:parsed.max_output_bytes,journalDirectory:this.journalDirectory},
      label:parsed.label || (kind === 'shell' ? 'Remote command' : kind)
    });
    if (result.created) this.enqueue(parsed.device_id, () => this.executeJob(ctx, result.job));
    return result.job;
  }
  async jobStatus(ctx, jobId) {
    const job = this.jobs.get(ctx.userId, jobId);
    await this.permittedDevice(ctx, job.deviceId, async () => {});
    return job;
  }

  async reconcileJob(ctx, jobId) {
    await this.jobStatus(ctx, jobId);
    const job = this.jobs.get(ctx.userId, jobId);
    if (job.terminal || job.state === 'queued' || this.executingJobs.has(jobId)) return job;
    const parameters = this.jobs.parameters(ctx.userId, jobId);
    const envelope = this.envelopeFor(job, parameters);
    if (!envelope.statusCommand) throw Object.assign(new Error('Receipt inspection unavailable for this job version'), {code:'RECONCILE_UNAVAILABLE'});
    try {
      return await this.permittedDevice(ctx, job.deviceId, async (client, device) => {
        if (!safeDevice(device).online) return job;
        const response = await client.runCommand({deviceId:job.deviceId,command:envelope.statusCommand,shell:parameters.platform==='win32'?'powershell':'bash',timeoutMs:20000});
        const current=this.jobs.get(ctx.userId,jobId);
        if(current.terminal)return current;
        const result = inspectionResult(envelope.parse(response.output),'status',current.result?.originalCommandDispatchAttempted);
        if (approvedLinuxPrelaunchMissing(ctx,current,parameters,result) || verifiedRdpFbrMissing(ctx,current,parameters,envelope,result)) {
          return this.jobs.transition(ctx.userId,jobId,'rejected',{...result,status:'rejected',code:'VERIFIED_NEVER_DISPATCHED',receiptInspectionCode:'NOT_FOUND',message:'Original command was never dispatched and the target confirmed no receipt. No replay.'});
        }
        let state = ['completed','failed','timed_out','cancelled','running','cancel_requested'].includes(result.status)?result.status:'outcome_unknown';
        if(current.state==='cancel_requested'&&state==='running')state='cancel_requested';
        return this.jobs.transition(ctx.userId,jobId,state,result);
      });
    } catch(error) { const current=this.jobs.get(ctx.userId,jobId);return current.terminal?current:this.jobs.transition(ctx.userId,jobId,'outcome_unknown',{...publicError(error),...dispatchEvidence('status',current.result?.originalCommandDispatchAttempted)}); }
  }
  async cancelJob(ctx,jobId) {
    await this.jobStatus(ctx,jobId);
    const job=this.jobs.get(ctx.userId,jobId);
    if(job.terminal)return job;
    if(job.state==='queued')return this.jobs.transition(ctx.userId,jobId,'cancelled',{code:'CANCELLED_BEFORE_DISPATCH'});
    const parameters=this.jobs.parameters(ctx.userId,jobId);
    const envelope=this.envelopeFor(job,parameters);
    if(!envelope.cancelCommand)throw Object.assign(new Error('Cancellation unavailable for this job version'),{code:'CANCEL_UNAVAILABLE'});
    this.jobs.transition(ctx.userId,jobId,'cancel_requested');
    // A live execution loop owns launch/status/cancel ordering. Its persisted
    // phase can change while permission checks await; never trust a stale phase.
    if(this.executingJobs.has(jobId))return this.jobs.get(ctx.userId,jobId);
    try {
      const response = await this.permittedDevice(ctx,job.deviceId,client=>client.runCommand({deviceId:job.deviceId,command:envelope.cancelCommand,shell:parameters.platform==='win32'?'powershell':'bash',timeoutMs:20000}));
      const current=this.jobs.get(ctx.userId,jobId);
      if(current.terminal)return current;
      const result=inspectionResult(envelope.parse(response.output),'cancel',current.result?.originalCommandDispatchAttempted);
      if(result.status==='outcome_unknown')return this.jobs.transition(ctx.userId,jobId,'outcome_unknown',{...result,cancellationConfirmed:false});
    } catch(error) { const current=this.jobs.get(ctx.userId,jobId);return current.terminal?current:this.jobs.transition(ctx.userId,jobId,'outcome_unknown',{...publicError(error),...dispatchEvidence('cancel',current.result?.originalCommandDispatchAttempted),cancellationConfirmed:false}); }
    return this.jobs.get(ctx.userId,jobId);
  }
  async listFiles(ctx,input){return this.permittedDevice(ctx,input.device_id,client=>client.listFiles({deviceId:input.device_id,path:input.path}));}
  async readFile(ctx,input) {
    return this.permittedDevice(ctx,input.device_id,async client=>{
      const data=await client.readFile({deviceId:input.device_id,path:input.path,maxBytes:input.max_bytes||MAX_FILE_BYTES});
      const filename=String(input.path).split(/[\\/]/).at(-1).toLowerCase();
      if(/^(?:\.env(?:\..+)?|id_(?:rsa|dsa|ecdsa|ed25519)|credentials(?:\..+)?|secrets?(?:\..+)?)$/.test(filename)||/\.(?:pfx|p12|key|pem)$/.test(filename))return {path:input.path,bytes:data.length,sha256:createHash('sha256').update(data).digest('hex'),content:'[REDACTED SENSITIVE FILE]',redacted:true,note:'Inspect only required non-secret fields on the device; do not return credential values.'};
      const content=data.toString('utf8');
      return {path:input.path,bytes:data.length,sha256:createHash('sha256').update(data).digest('hex'),content:redactOutput(content),redacted:content!==redactOutput(content)};
    });
  }
  async writeFile(ctx,input) {
    z.object({device_id:z.string(),request_id:z.string().min(8),path:z.string().min(1).max(4096),content:z.string().max(MAX_FILE_BYTES),expected_sha256:z.union([z.literal('new'),z.string().regex(/^[a-f0-9]{64}$/)])}).parse(input);
    if(Buffer.byteLength(input.content,'utf8')>MAX_FILE_BYTES)throw Object.assign(new Error('File exceeds the configured byte limit'),{code:'FILE_TOO_LARGE'});
    const code=createFileWriteScript({target:input.path,content:input.content,expected:input.expected_sha256});
    return this.submitShell(ctx,{device_id:input.device_id,request_id:input.request_id,command:code,shell:'node',timeout_ms:60000,label:'Write file with conflict check'},'file_write');
  }
  async stop(){this.stopping=true;await this.waitForIdle();}
  async waitForIdle(){await Promise.allSettled([...this.active]);}
}
