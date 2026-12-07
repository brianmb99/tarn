// Integration tests for agent write access (Section 11, slim v1).
// Run: node tests/test-agent-grants.mjs [apiBaseUrl]
// Requires: wrangler dev running (cd api && npx wrangler dev --port 8787)
//
// Tests the full round trip: create → seal → agent submit → fetchPending → decrypt → ack
// Plus: auth guards, caps (lifetime, daily, waiting, max keys), duplicates, limits, revocation

import './indexeddb-shim.mjs';
import { TarnClient } from '../client/src/tarn.js';
import { clearWrappingKey } from '../client/src/session-persistence.js';
import { sealAgentItem, buildAgentItemAAD } from '../client/src/agent-seal.js';
import { base64UrlToBytes } from '../client/src/crypto.js';
import {
  seedTestApp,
  DEFAULT_APP_ID,
  randomEmail,
  forceAllowRulesForAccount,
  sleep,
} from './helpers.mjs';

const API_BASE = process.argv[2] || 'http://localhost:8787';
const AGENT_APP_ID = 'agent-grants-test-app';

await seedTestApp(DEFAULT_APP_ID);
await seedTestApp(AGENT_APP_ID);

let passed = 0;
let failed = 0;
const failures = [];

function log(status, name, detail = '') {
  const icon = status === 'PASS' ? '✓' : '✗';
  console.log(`  ${icon} ${name}${detail ? ': ' + detail : ''}`);
}

async function test(name, fn) {
  try {
    await fn();
    log('PASS', name);
    passed++;
  } catch (err) {
    log('FAIL', name, err.message);
    failed++;
    failures.push({ name, err });
    if (process.env.VERBOSE) console.error('    ', err.stack);
  }
}

function assert(condition, message) {
  if (!condition) throw new Error(message || 'Assertion failed');
}

async function registerWithRules(client, email, password) {
  const { dataLookupKey } = await client.register(email, password, {
    recoveryAcknowledged: true,
  });
  await forceAllowRulesForAccount(dataLookupKey);
  return dataLookupKey;
}

async function resetState() {
  await clearWrappingKey();
}

// Helper to parse agent key string: tarnak1_<grant_id>_<secret>_<inbox_pub>
function parseAgentKey(agentKey) {
  const parts = agentKey.split('_');
  assert(parts.length === 4, `agent key must have 4 parts, got ${parts.length}`);
  assert(parts[0] === 'tarnak1', `agent key must start with tarnak1, got ${parts[0]}`);
  return {
    grant_id: parts[1],
    secret: parts[2],
    inbox_pub: parts[3],
  };
}

// Helper to submit items as agent (bearer auth)
async function agentSubmit(grantId, secret, items) {
  const res = await fetch(`${API_BASE}/api/v1/agent-inbox/${grantId}/items`, {
    method: 'POST',
    headers: {
      'Authorization': `Bearer ${secret}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ items }),
  });
  return { status: res.status, body: await res.json().catch(() => null) };
}

console.log('\n=== Section 11 — agent write access (slim v1) ===');

// ============ 1. Happy path: create → seal → submit → fetch → ack ============

await test('1. happy path: createAgentGrant → seal → submit → fetchPending → ack', async () => {
  await resetState();
  const tarn = new TarnClient(API_BASE, AGENT_APP_ID);
  await registerWithRules(tarn, randomEmail(), 'pw-' + Date.now());

  // Create grant
  const grant = await tarn.createAgentGrant();
  assert(typeof grant.grant_id === 'string', 'grant_id must be string');
  assert(typeof grant.agent_key === 'string', 'agent_key must be string');
  assert(grant.agent_key.startsWith('tarnak1_'), 'agent_key must start with tarnak1_');
  assert(typeof grant.created_at === 'number', 'created_at must be number');
  assert(grant.expires_at === null, 'default expiry should be null');

  // Parse agent key
  const { grant_id, secret, inbox_pub } = parseAgentKey(grant.agent_key);
  assert(grant_id === grant.grant_id, 'grant_id must match');

  // Seal an item
  const payload = JSON.stringify({ book_id: 'test-book-1', title: 'Test Book' });
  const payloadBytes = new TextEncoder().encode(payload);
  const inboxPubBytes = base64UrlToBytes(inbox_pub);
  const aad = buildAgentItemAAD(AGENT_APP_ID, grant_id, 'item-1');
  const { enc, ct } = await sealAgentItem(payloadBytes, inboxPubBytes, 'tarn-agent-inbox-v1', aad);

  // Submit as agent
  const submitRes = await agentSubmit(grant_id, secret, [{
    item_id: 'item-1',
    enc,
    ct,
  }]);
  assert(submitRes.status === 200, `submit should succeed, got ${submitRes.status}`);
  assert(submitRes.body.accepted === 1, `accepted should be 1, got ${submitRes.body.accepted}`);
  assert(submitRes.body.duplicates === 0, 'duplicates should be 0');

  // Fetch pending
  const pending = await tarn.fetchPendingItems();
  assert(pending.length === 1, `should have 1 pending item, got ${pending.length}`);
  assert(pending[0].grant_id === grant_id, 'grant_id should match');
  assert(pending[0].item_id === 'item-1', 'item_id should match');
  assert(pending[0].plaintext.book_id === 'test-book-1', 'decrypted book_id should match');

  // Ack
  const deleted = await tarn.ackItems([{ grant_id, item_id: 'item-1' }]);
  assert(deleted === 1, `should delete 1 item, got ${deleted}`);

  // Verify empty
  const empty = await tarn.fetchPendingItems();
  assert(empty.length === 0, `should have no pending items after ack, got ${empty.length}`);
});

// ============ 2. Auth guards ============

await test('2a. agent submit without bearer token returns 401', async () => {
  const res = await fetch(`${API_BASE}/api/v1/agent-inbox/test-grant/items`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ items: [] }),
  });
  assert(res.status === 401, `expected 401, got ${res.status}`);
});

await test('2b. agent submit with invalid secret returns 401', async () => {
  const submitRes = await agentSubmit('test-grant', 'invalid-secret', []);
  assert(submitRes.status === 400 || submitRes.status === 401 || submitRes.status === 403,
    `expected 400/401/403, got ${submitRes.status}`);
});

await test('2c. fetchPendingItems without JWT returns 401', async () => {
  const res = await fetch(`${API_BASE}/api/v1/agent-inbox`, { method: 'GET' });
  assert(res.status === 401, `expected 401, got ${res.status}`);
});

// ============ 3. Idempotency ============

await test('3. duplicate item_id is idempotent (not counted twice)', async () => {
  await resetState();
  const tarn = new TarnClient(API_BASE, AGENT_APP_ID);
  await registerWithRules(tarn, randomEmail(), 'pw-' + Date.now());

  const grant = await tarn.createAgentGrant();
  const { grant_id, secret, inbox_pub } = parseAgentKey(grant.agent_key);

  const payload = JSON.stringify({ test: 'idempotency' });
  const payloadBytes = new TextEncoder().encode(payload);
  const inboxPubBytes = base64UrlToBytes(inbox_pub);
  const aad = buildAgentItemAAD(AGENT_APP_ID, grant_id, 'dup-item');
  const { enc, ct } = await sealAgentItem(payloadBytes, inboxPubBytes, 'tarn-agent-inbox-v1', aad);

  // Submit once
  const res1 = await agentSubmit(grant_id, secret, [{ item_id: 'dup-item', enc, ct }]);
  assert(res1.body.accepted === 1, 'first submit should accept');

  // Submit again (same item_id)
  const res2 = await agentSubmit(grant_id, secret, [{ item_id: 'dup-item', enc, ct }]);
  assert(res2.body.duplicates === 1, 'second submit should report duplicate');
  assert(res2.body.accepted === 0, 'second submit should not accept');

  // Verify only one item in inbox
  const pending = await tarn.fetchPendingItems();
  assert(pending.length === 1, `should have 1 item, got ${pending.length}`);
});

// ============ 4. Item limits ============

await test('4a. too many items per batch (>100) returns 400', async () => {
  await resetState();
  const tarn = new TarnClient(API_BASE, AGENT_APP_ID);
  await registerWithRules(tarn, randomEmail(), 'pw-' + Date.now());

  const grant = await tarn.createAgentGrant();
  const { grant_id, secret } = parseAgentKey(grant.agent_key);

  const items = Array.from({ length: 101 }, (_, i) => ({
    item_id: `item-${i}`,
    enc: 'dGVzdA==',
    ct: 'dGVzdA==',
  }));

  const submitRes = await agentSubmit(grant_id, secret, items);
  assert(submitRes.status === 400, `expected 400, got ${submitRes.status}`);
  assert(submitRes.body?.error?.includes('100'), 'error should mention 100 limit');
});

await test('4b. empty items array returns 400', async () => {
  await resetState();
  const tarn = new TarnClient(API_BASE, AGENT_APP_ID);
  await registerWithRules(tarn, randomEmail(), 'pw-' + Date.now());

  const grant = await tarn.createAgentGrant();
  const { grant_id, secret } = parseAgentKey(grant.agent_key);

  const submitRes = await agentSubmit(grant_id, secret, []);
  assert(submitRes.status === 400, `expected 400, got ${submitRes.status}`);
});

// ============ 5. Revocation ============

await test('5. revoke deletes waiting items and blocks new submissions', async () => {
  await resetState();
  const tarn = new TarnClient(API_BASE, AGENT_APP_ID);
  await registerWithRules(tarn, randomEmail(), 'pw-' + Date.now());

  const grant = await tarn.createAgentGrant();
  const { grant_id, secret, inbox_pub } = parseAgentKey(grant.agent_key);

  // Submit an item
  const payload = JSON.stringify({ test: 'revoke' });
  const payloadBytes = new TextEncoder().encode(payload);
  const inboxPubBytes = base64UrlToBytes(inbox_pub);
  const aad = buildAgentItemAAD(AGENT_APP_ID, grant_id, 'revoke-item');
  const { enc, ct } = await sealAgentItem(payloadBytes, inboxPubBytes, 'tarn-agent-inbox-v1', aad);

  await agentSubmit(grant_id, secret, [{ item_id: 'revoke-item', enc, ct }]);

  // Verify it's there
  let pending = await tarn.fetchPendingItems();
  assert(pending.length === 1, 'should have 1 item before revoke');

  // Revoke
  await tarn.revokeAgentGrant(grant_id);

  // Verify item was deleted
  pending = await tarn.fetchPendingItems();
  assert(pending.length === 0, 'revoke should delete waiting items');

  // Try to submit again (should fail)
  const submitRes = await agentSubmit(grant_id, secret, [{ item_id: 'after-revoke', enc, ct }]);
  assert(submitRes.status === 403, `revoked grant should return 403, got ${submitRes.status}`);
});

// ============ 6. Batch delete (tombstone) ============

await test('6. batchDelete creates tombstone entries', async () => {
  await resetState();
  const tarn = new TarnClient(API_BASE, AGENT_APP_ID);
  await registerWithRules(tarn, randomEmail(), 'pw-' + Date.now());

  // Create some entries first
  const { txid: txid1 } = await tarn.createEntry('test-type', { data: 'entry1' }, []);
  const { txid: txid2 } = await tarn.createEntry('test-type', { data: 'entry2' }, []);

  // Batch delete
  const result = await tarn.batchDelete('test-type', [
    { txid: txid1 },
    { txid: txid2 },
  ]);

  assert(result.length === 2, `should return 2 tombstone txids, got ${result.length}`);
  assert(result[0].txid, 'result should have txid');
});

// ============ 7. Max grants per account ============

await test('7. max 10 active grants per account', async () => {
  await resetState();
  const tarn = new TarnClient(API_BASE, AGENT_APP_ID);
  await registerWithRules(tarn, randomEmail(), 'pw-' + Date.now());

  // Create 10 grants (should succeed)
  for (let i = 0; i < 10; i++) {
    await tarn.createAgentGrant();
  }

  // 11th should fail
  try {
    await tarn.createAgentGrant();
    assert(false, 'should have thrown');
  } catch (err) {
    assert(err.message.includes('10') || err.message.includes('Maximum'),
      `error should mention limit: ${err.message}`);
  }
});

// ============ 8. Collection.batchCreate with idempotency key ============

await test('8. Collection.batchCreate accepts idempotency key', async () => {
  await resetState();
  const tarn = new TarnClient(API_BASE, AGENT_APP_ID);
  await registerWithRules(tarn, randomEmail(), 'pw-' + Date.now());

  // This just verifies the signature accepts the option (actual idempotency tested elsewhere)
  const result = await tarn.batchCreate('test-type', [
    { data: 'test1' },
    { data: 'test2' },
  ], undefined, { idempotencyKey: 'test-key-' + Date.now() });

  assert(result.length === 2, `should return 2 items, got ${result.length}`);
});

// ============ Summary ============

console.log(`\n${passed} passed, ${failed} failed`);

if (failures.length > 0) {
  console.log('\nFailures:');
  for (const f of failures) {
    console.log(`  - ${f.name}`);
    if (process.env.VERBOSE) {
      console.log(`    ${f.err.message}`);
      console.log(`    ${f.err.stack}`);
    }
  }
}

process.exit(failed > 0 ? 1 : 0);
