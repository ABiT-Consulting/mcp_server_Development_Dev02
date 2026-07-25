import fs from 'node:fs';

const org = 'abit-consulting';
const project = 'Common';
const groupId = 2427;
const patPath = 'C:/Code/BaladiOps/.pat_devops';
const pat = fs.readFileSync(patPath, 'utf8').trim();
if (!pat) throw new Error('PAT file is empty');
const auth = Buffer.from(':' + pat).toString('base64');
const headers = { Authorization: 'Basic ' + auth, Accept: 'application/json', 'Content-Type': 'application/json' };
const psTaskId = 'e213ff0f-5d5c-4791-802d-52ea3e7be1f1';
const stamp = new Date().toISOString().replace(/[-:]/g, '').replace(/\..+/, '').replace('T', '_');
const namePrefix = 'Codex-BALADI-RepairIntegration';
const definitionName = `${namePrefix}-${stamp}`;

const remoteScript = fs.readFileSync('C:/Code/BaladiOps/retry_missing_payload.ps1','utf8');

function releaseDefinition() {
  return {
    name: definitionName,
    path: '\\',
    description: 'Repair/check BALADI local read-only MCP integration through Azure DevOps deployment group.',
    releaseNameFormat: `${namePrefix}-$(rev:r)`,
    variables: {},
    variableGroups: [],
    artifacts: [],
    triggers: [],
    tags: ['codex', 'baladi'],
    properties: {
      DefinitionCreationSource: { '$type': 'System.String', '$value': 'ReleaseNew' },
      IntegrateBoardsWorkItems: { '$type': 'System.String', '$value': 'False' }
    },
    environments: [{
      name: 'RunScript', rank: 1, variables: {}, variableGroups: [], conditions: [{ conditionType: 'event', name: 'ReleaseStarted', value: '' }], demands: [], deployStep: { id: 0 },
      preDeployApprovals: { approvals: [{ rank: 1, isAutomated: true, isNotificationOn: false, id: 0 }], approvalOptions: { requiredApproverCount: null, releaseCreatorCanBeApprover: false, autoTriggeredAndPreviousEnvironmentApprovedCanBeSkipped: false, enforceIdentityRevalidation: false, timeoutInMinutes: 0, executionOrder: 'beforeGates' } },
      postDeployApprovals: { approvals: [{ rank: 1, isAutomated: true, isNotificationOn: false, id: 0 }], approvalOptions: { requiredApproverCount: null, releaseCreatorCanBeApprover: false, autoTriggeredAndPreviousEnvironmentApprovedCanBeSkipped: false, enforceIdentityRevalidation: false, timeoutInMinutes: 0, executionOrder: 'afterSuccessfulGates' } },
      deployPhases: [{
        name: 'RunScript', phaseType: 'machineGroupBasedDeployment', rank: 1,
        deploymentInput: { healthPercent: 0, deploymentHealthOption: 'Custom', tags: [], skipArtifactsDownload: true, artifactsDownloadInput: { downloadInputs: [] }, queueId: groupId, demands: [], enableAccessToken: false, timeoutInMinutes: 5, jobCancelTimeoutInMinutes: 1, condition: 'succeeded()', overrideInputs: {} },
        workflowTasks: [{ taskId: psTaskId, version: '2.*', name: 'Run script', refName: '', enabled: true, alwaysRun: false, continueOnError: false, timeoutInMinutes: 0, retryCountOnTaskFailure: 0, condition: 'succeeded()', overrideInputs: {}, environment: {}, inputs: { targetType: 'inline', script: remoteScript, errorActionPreference: 'stop', warningPreference: 'default', informationPreference: 'default', verbosePreference: 'default', debugPreference: 'default', progressPreference: 'silentlyContinue', failOnStderr: 'false', ignoreLASTEXITCODE: 'false', pwsh: 'false', workingDirectory: '$(System.DefaultWorkingDirectory)', runScriptInSeparateScope: 'false', showWarnings: 'true' } }]
      }],
      retentionPolicy: { daysToKeep: 1, releasesToKeep: 1, retainBuild: false },
      executionPolicy: { concurrencyCount: 1, queueDepthCount: 0 }, schedules: [], environmentTriggers: [], properties: {}
    }]
  };
}

async function postJson(url, body) {
  const res = await fetch(url, { method: 'POST', headers, body: JSON.stringify(body) });
  const text = await res.text();
  if (!res.ok) throw new Error(`POST ${url} -> ${res.status}: ${text.slice(0, 500)}`);
  return JSON.parse(text);
}
async function getJson(url) {
  const res = await fetch(url, { headers: { Authorization: 'Basic ' + auth, Accept: 'application/json' } });
  const text = await res.text();
  if (!res.ok) throw new Error(`GET ${url} -> ${res.status}: ${text.slice(0, 500)}`);
  return JSON.parse(text);
}
async function getText(url) {
  const res = await fetch(url, { headers: { Authorization: 'Basic ' + auth, Accept: 'text/plain' } });
  const text = await res.text();
  if (!res.ok) throw new Error(`GET log -> ${res.status}: ${text.slice(0, 300)}`);
  return text;
}

const encProject = encodeURIComponent(project);
const defUrl = `https://vsrm.dev.azure.com/${org}/${encProject}/_apis/release/definitions?api-version=7.1`;
const def = await postJson(defUrl, releaseDefinition());
const relUrl = `https://vsrm.dev.azure.com/${org}/${encProject}/_apis/release/releases?api-version=7.1`;
let release = await postJson(relUrl, { definitionId: def.id, description: 'Repair/check BALADI local read-only MCP integration through Azure DevOps deployment group.', isDraft: false, reason: 'manual', manualEnvironments: null });
const start = Date.now();
let env = release.environments?.[0];
while (Date.now() - start < 30000) {
  await new Promise(r => setTimeout(r, 5000));
  release = await getJson(`https://vsrm.dev.azure.com/${org}/${encProject}/_apis/release/releases/${release.id}?api-version=7.1`);
  env = release.environments?.[0];
  if (['succeeded','rejected','failed','canceled'].includes(env?.status)) break;
}
let log = '';
try {
  const phase = env?.deploySteps?.[0]?.releaseDeployPhases?.[0];
  const job = phase?.deploymentJobs?.[0];
  const task = job?.tasks?.find(t => t.name === 'Run script');
  if (task?.logUrl) log = await getText(`${task.logUrl}?api-version=7.1`);
} catch (e) { log = 'LOG_FETCH_ERROR: ' + e.message; }
console.log(JSON.stringify({ definitionId: def.id, definitionName: def.name, releaseId: release.id, releaseName: release.name, releaseWebUrl: release._links?.web?.href, environmentStatus: env?.status, agentName: env?.deploySteps?.[0]?.releaseDeployPhases?.[0]?.deploymentJobs?.[0]?.job?.agentName || null, log }, null, 2));






