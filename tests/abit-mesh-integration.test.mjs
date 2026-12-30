import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { runMeshPilot } from '../scripts/abit-mesh-pilot.mjs';

test('real isolated MeshCentral 1.3.2 and foreground Windows native agent', {
  skip: process.env.ABIT_RUN_MESH_INTEGRATION !== '1',
  timeout: 300000
}, async () => {
  let callbackFinished = false;
  const report = await runMeshPilot({
    onReady: async context => {
      assert.equal(new URL(context.baseUrl).hostname, '127.0.0.1');
      assert.equal(new URL(context.baseUrl).pathname, '/console/');
      assert(Buffer.isBuffer(context.tlsCa));
      assert.match(context.deviceId, /^node\/console\//);
      assert.equal(path.relative(context.runtimeDirectory, context.fixtureDirectory), 'fixtures');
      for (const identity of [context.owner, context.operator, context.denied]) {
        assert.equal(typeof identity.password, 'string');
        assert.equal(typeof identity.cookie, 'string');
        assert.equal(identity.userId, 'user/console/' + identity.username);
      }
      await Promise.resolve();
      callbackFinished = true;
      // The pilot must omit arbitrary callback return data from its public report.
      return { privateSentinel: 'callback-only' };
    }
  });
  assert.equal(callbackFinished, true);
  assert.equal(report.status, 'passed');
  assert.equal(report.cleanup.processesStopped, true);
  assert.equal(report.cleanup.serviceInstalled, false);
  assert.equal(JSON.stringify(report).includes('callback-only'), false);
});
