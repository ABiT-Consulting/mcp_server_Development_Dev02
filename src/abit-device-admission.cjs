'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');
const MARKER = 'ABIT-PAIRING/v1:';
const groupPattern = /^mesh\/[^/]*\/[A-Za-z0-9@$]{64}$/;
const nodePattern = /^node\/[^/]*\/[A-Za-z0-9@$]{64}$/;

function prepareDeviceAdmissionRegistry(db) {
  db.exec(`CREATE TABLE IF NOT EXISTS ar_removed_nodes(node_id TEXT PRIMARY KEY,actor TEXT NOT NULL,name TEXT NOT NULL,at INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS abit_device_admissions (
    group_id TEXT PRIMARY KEY, pairing_id TEXT NOT NULL UNIQUE, owner_user_id TEXT NOT NULL,
    node_id TEXT UNIQUE, state TEXT NOT NULL CHECK(state IN ('pending','bound','accepted','revoked')),
    first_admit_until INTEGER NOT NULL, accepted_at INTEGER, revoked_at INTEGER
  );`);
}

function assertDeviceAdmissionRegistry(databasePath) {
  if (typeof databasePath !== 'string' || !path.isAbsolute(databasePath)) throw new Error('ADMISSION_DATABASE_INVALID');
  const stat = fs.lstatSync(databasePath, { bigint: true });
  if (!stat.isFile() || stat.isSymbolicLink() || (process.platform !== 'win32' && ((Number(stat.mode) & 0o077) !== 0 || Number(stat.uid) !== process.getuid()))) throw new Error('ADMISSION_DATABASE_PRIVATE');
  const db = new DatabaseSync(databasePath, { readOnly: true });
  try {
    const columns = db.prepare('PRAGMA table_info(abit_device_admissions)').all().map(value => value.name);
    for (const name of ['group_id','pairing_id','owner_user_id','node_id','state','first_admit_until','accepted_at','revoked_at']) if (!columns.includes(name)) throw new Error('ADMISSION_SCHEMA_REQUIRED');
    return { ready: true, schema: 1 };
  } finally { db.close(); }
}

function createDeviceAdmissionGuard({ databasePath, now = () => Math.floor(Date.now() / 1000) }) {
  if (typeof databasePath !== 'string' || !path.isAbsolute(databasePath)) throw new Error('ADMISSION_DATABASE_INVALID');
  const stat = fs.lstatSync(databasePath, { bigint: true });
  if (!stat.isFile() || stat.isSymbolicLink() || (process.platform !== 'win32' && ((Number(stat.mode) & 0o077) !== 0 || Number(stat.uid) !== process.getuid()))) throw new Error('ADMISSION_DATABASE_PRIVATE');
  const db = new DatabaseSync(databasePath);
  try {
    db.exec('PRAGMA busy_timeout=1000; PRAGMA foreign_keys=ON;');
  // The launcher/gateway creates this table. The guard never silently creates a
  // new empty registry that could forget durable revocations.
    db.prepare('SELECT group_id FROM abit_device_admissions LIMIT 1').get();
  } catch (error) { db.close(); throw error; }
  let closed = false, fenced = false;
  function check({ groupId, nodeId, managedHint = false, mayAdmit = true }) {
    if (closed || fenced || !groupPattern.test(groupId || '') || !nodePattern.test(nodeId || '') || groupId.split('/')[1] !== nodeId.split('/')[1]) return { allowed: false, managed: true, reason: 'invalid_identity' };
    try {
      let current;
      try { current = fs.lstatSync(databasePath, { bigint: true }); } catch { fenced = true; return { allowed: false, managed: true, reason: 'registry_unavailable' }; }
      if (!current.isFile() || current.isSymbolicLink() || current.dev !== stat.dev || current.ino !== stat.ino || (process.platform !== 'win32' && ((Number(current.mode) & 0o077) !== 0 || current.uid !== stat.uid))) { fenced = true; return { allowed: false, managed: true, reason: 'registry_replaced' }; }
      if (db.prepare('SELECT 1 FROM ar_removed_nodes WHERE node_id=?').get(nodeId)) return { allowed:false, managed:true, reason:'admin_removed' };
      const rows = db.prepare('SELECT * FROM abit_device_admissions WHERE group_id=? OR node_id=?').all(groupId, nodeId);
      const group = rows.find(value => value.group_id === groupId);
      // A public certificate ID is not proof of possession. An unadmitted bind
      // in another group must never reserve or disrupt an existing pilot.
      const provenNode = rows.find(value => value.node_id === nodeId && Number.isSafeInteger(value.accepted_at));
      if (!group && !provenNode) return { allowed: !managedHint, managed: Boolean(managedHint), reason: managedHint ? 'unregistered_managed_group' : 'legacy_group' };
      if (!group || (provenNode && provenNode.group_id !== groupId) || group.node_id !== nodeId || group.state === 'revoked') return { allowed: false, managed: true, reason: 'identity_not_bound' };
      const record = group, time = now();
      if (record.state === 'accepted' && Number.isSafeInteger(record.accepted_at)) return { allowed: true, managed: true, reason: 'accepted' };
      if (!mayAdmit || record.state !== 'bound' || record.first_admit_until <= time) return { allowed: false, managed: true, reason: 'first_admission_expired' };
      // Only called by the pinned native hook after certificate proof. A single
      // atomic write survives gateway outages and concurrent native reconnects.
      const changed = db.prepare("UPDATE abit_device_admissions SET state='accepted',accepted_at=? WHERE group_id=? AND node_id=? AND state='bound' AND first_admit_until>?").run(time, groupId, nodeId, time).changes;
      if (changed === 1) return { allowed: true, managed: true, reason: 'first_admission' };
      const fresh = db.prepare('SELECT state,node_id,accepted_at FROM abit_device_admissions WHERE group_id=?').get(groupId);
      return { allowed: fresh?.state === 'accepted' && fresh.node_id === nodeId && Number.isSafeInteger(fresh.accepted_at), managed: true, reason: 'concurrent_admission' };
    } catch { return { allowed: false, managed: true, reason: 'registry_unavailable' }; }
  }
  return { check, close() { if (!closed) { closed = true; db.close(); } } };
}

module.exports = { assertDeviceAdmissionRegistry, createDeviceAdmissionGuard, prepareDeviceAdmissionRegistry, PAIRING_GROUP_MARKER: MARKER };
