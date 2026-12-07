// Integration tests for agent write access (protocol §11, slim v1).
// Run: node --import tsx tests/test-agent-grants.mjs [apiBaseUrl]
//   or: npm run test:agent-grants
// Requires: wrangler dev with local D1 migrated (cd api && npx wrangler dev --port 8787)
//
// Exercises the real SDK against the real Worker runtime: createAgentGrant →
// agent seals and submits with only the agent key → fetchPendingAgentItems →
// ack, plus auth failures, a cap, revocation, batchDelete and batchCreate
// idempotency. Each test uses a fresh account and its own client IP, so the
// per-IP bad-auth limiter (which persists in local KV) never leaks between
// tests or runs. Cap and limiter edge cases are covered exhaustively by
// tests/unit/agent-grants.test.js.

import './indexeddb-shim.mjs';
import { execSync } from 'node:child_process';
import { TarnClient } from '../client/src/tarn.js';
import { clearWrappingKey } from '../client/src/session-persistence.js';
import {
  AgentSubmitError,
  parseAgentKey,
  sealAgentItem,
  submitAgentItems,
} from '../client/src/agent-seal.js';
import { seedTestApp, randomEmail, forceAllowRulesForAccount } from './helpers.mjs';

const API_BASE = process.argv[2] || 'http://localhost:8787';
const APP_ID = 'agent-grants-test-app';

await seedTestApp(APP_ID);

let passed = 0;
let failed = 0;
const failures = [];

async function test(name, fn) {
  await clearWrappingKey();
  try {
    await fn();
    console.log(`  ✓ ${name}`);
    passed++;
  } catch (err) {
    console.log(`  ✗ ${name}: ${err.message}`);
    failed++;
    failures.push({ name, err });
    if (process.env.VERBOSE) console.error('    ', err.stack);
  }
}

function assert(condition, message) {
  if (!condition) throw new Error(message || 'Assertion failed');
}

function assertEq(actual, expected, message) {
  const a = JSON.stringify(actual);
  const e = JSON.stringify(expected);
  if (a !== e) throw new Error(`${message}: expected ${e}, got ${a}`);
}

function testIp() {
  const r = () => Math.floor(Math.random() * 254) + 1;
  return `10.${r()}.${r()}.${r()}`;
}

function agentFetch(ip) {
  return (url, init = {}) => {
    const headers = new Headers(init.headers);
    headers.set('CF-Connecting-IP', ip);
    return fetch(url, { ...init, headers });
  };
}

async function newUser() {
  const client = new TarnClient(API_BASE, APP_ID);
  const { dataLookupKey } = await client.register(randomEmail(), `pw-${Date.now()}-${Math.random()}`, {
    recoveryAcknowledged: true,
  });
  await forceAllowRulesForAccount(dataLookupKey);
  return client;
}

async function rawSubmit(ip, grantId, secret, items) {
  const res = await agentFetch(ip)(`${API_BASE}/api/v1/agent-inbox/${grantId}/items`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...(secret ? { Authorization: `Bearer ${secret}` } : {}) },
    body: JSON.stringify({ items }),
  });
  return { status: res.status, text: await res.text() };
}

function d1(sql) {
  execSync(`npx wrangler d1 execute tarn-api --local --command "${sql}"`, {
    cwd: new URL('../api', import.meta.url).pathname, stdio: 'pipe', timeout: 30000,
  });
}

const text = (b) => new TextDecoder().decode(b);

console.log('\n=== Section 11 — agent write access (slim v1) ===');

await test('round trip: create → seal → submit → fetchPending (opened) → ack → empty', async () => {
  const tarn = await newUser();
  const grant = await tarn.createAgentGrant({ label: 'integration' });
  assert(grant.agent_key.startsWith('tarnak1.'), 'agent key prefix');
  const key = parseAgentKey(grant.agent_key);
  assertEq(key.grantId, grant.grant_id, 'grant id in key');
  assertEq(key.app, APP_ID, 'app in key');

  const ip = testIp();
  const items = [
    await sealAgentItem(grant.agent_key, 'book-1', JSON.stringify({ title: 'Dune' })),
    await sealAgentItem(grant.agent_key, 'book-2', JSON.stringify({ title: 'Emma' })),
  ];
  const sub = await submitAgentItems({ apiBase: API_BASE, agentKey: grant.agent_key, items, fetch: agentFetch(ip) });
  assertEq([sub.accepted, sub.duplicate], [2, 0], 'submit counts');
  assertEq(sub.remaining, { lifetime: 9998, daily: 2998, waiting: 4998 }, 'remaining');

  const page = await tarn.fetchPendingAgentItems();
  assertEq(page.rejected, [], 'rejected');
  assertEq(page.items.map((i) => [i.item_id, JSON.parse(text(i.plaintext)).title]),
    [['book-1', 'Dune'], ['book-2', 'Emma']], 'opened items');

  assertEq(await tarn.ackAgentItems(page.items), 2, 'acked');
  assertEq((await tarn.fetchPendingAgentItems()).items, [], 'inbox empty after ack');

  const [info] = await tarn.listAgentGrants();
  assertEq([info.label, info.has_local_key, info.items_used, info.waiting], ['integration', true, 2, 0], 'list');
});

await test('duplicates are reported and not re-stored', async () => {
  const tarn = await newUser();
  const grant = await tarn.createAgentGrant();
  const ip = testIp();
  const a = await sealAgentItem(grant.agent_key, 'a', 'A');
  const b = await sealAgentItem(grant.agent_key, 'b', 'B');
  const opts = { apiBase: API_BASE, agentKey: grant.agent_key, fetch: agentFetch(ip) };
  await submitAgentItems({ ...opts, items: [a] });
  const r = await submitAgentItems({ ...opts, items: [a, b, b] });
  assertEq([r.accepted, r.duplicate], [1, 2], 'accepted vs duplicate');
  assertEq((await tarn.fetchPendingAgentItems()).items.map((i) => i.item_id), ['a', 'b'], 'stored once');
});

await test('401 for missing/malformed bearer; uniform 403 for wrong secret, unknown and revoked grants', async () => {
  const tarn = await newUser();
  const grant = await tarn.createAgentGrant();
  const revoked = await tarn.createAgentGrant();
  await tarn.revokeAgentGrant(revoked.grant_id);
  const key = parseAgentKey(grant.agent_key);
  const rkey = parseAgentKey(revoked.agent_key);
  const ip = testIp();
  const items = [await sealAgentItem(grant.agent_key, 'x', 'x')];

  assertEq((await rawSubmit(ip, key.grantId, null, items)).status, 401, 'no bearer');
  assertEq((await rawSubmit(ip, key.grantId, 'short', items)).status, 401, 'malformed bearer');

  const wrong = await rawSubmit(ip, key.grantId, rkey.secret, items);
  const unknown = await rawSubmit(ip, 'AAAAAAAAAAAAAAAAAAAAAA', key.secret, items);
  const rev = await rawSubmit(ip, rkey.grantId, rkey.secret, items);
  for (const [why, r] of [['wrong secret', wrong], ['unknown', unknown], ['revoked', rev]]) {
    assertEq(r.status, 403, why);
    assertEq(r.text, '{"error":"forbidden"}', `${why} body`);
  }
  assertEq((await tarn.fetchPendingAgentItems()).items, [], 'nothing stored');
});

await test('bad-auth limiter: 60 failures from one IP → 429, even for a valid secret', async () => {
  const tarn = await newUser();
  const grant = await tarn.createAgentGrant();
  const key = parseAgentKey(grant.agent_key);
  const ip = testIp();
  const items = [await sealAgentItem(grant.agent_key, 'x', 'x')];
  const wrongSecret = key.secret.startsWith('A') ? `B${key.secret.slice(1)}` : `A${key.secret.slice(1)}`;
  for (let i = 0; i < 60; i++) {
    assertEq((await rawSubmit(ip, key.grantId, wrongSecret, items)).status, 403, `attempt ${i}`);
  }
  assertEq((await rawSubmit(ip, key.grantId, key.secret, items)).status, 429, 'limited IP');
  assertEq((await rawSubmit(testIp(), key.grantId, key.secret, items)).status, 200, 'other IP');
});

await test('lifetime cap: 429 with cap and remaining counts', async () => {
  const tarn = await newUser();
  const grant = await tarn.createAgentGrant();
  d1(`UPDATE agent_grants SET items_used = 9999 WHERE grant_id = '${grant.grant_id}'`);
  const ip = testIp();
  const opts = { apiBase: API_BASE, agentKey: grant.agent_key, fetch: agentFetch(ip) };
  const err = await submitAgentItems({
    ...opts,
    items: [await sealAgentItem(grant.agent_key, 'c1', '1'), await sealAgentItem(grant.agent_key, 'c2', '2')],
  }).catch((e) => e);
  assert(err instanceof AgentSubmitError, 'expected AgentSubmitError');
  assertEq(err.status, 429, 'status');
  assertEq([err.body.cap, err.body.accepted, err.body.remaining.lifetime], ['lifetime', 0, 1], 'body');
  const ok = await submitAgentItems({ ...opts, items: [await sealAgentItem(grant.agent_key, 'c1', '1')] });
  assertEq(ok.remaining.lifetime, 0, 'last slot used');
});

await test('revoke deletes waiting items, blocks the agent and drops the local key', async () => {
  const tarn = await newUser();
  const grant = await tarn.createAgentGrant();
  const opts = { apiBase: API_BASE, agentKey: grant.agent_key, fetch: agentFetch(testIp()) };
  await submitAgentItems({ ...opts, items: [await sealAgentItem(grant.agent_key, 'r1', 'x')] });
  assertEq(await tarn.revokeAgentGrant(grant.grant_id), { revoked: true, deleted_items: 1 }, 'revoke');
  assertEq((await tarn.fetchPendingAgentItems()).items, [], 'items deleted');
  const err = await submitAgentItems({ ...opts, items: [await sealAgentItem(grant.agent_key, 'r2', 'y')] })
    .catch((e) => e);
  assertEq(err.status, 403, 'agent blocked');
  const [info] = await tarn.listAgentGrants();
  assert(info.revoked_at > 0 && info.has_local_key === false, 'listed as revoked without local key');
});

await test('max 10 active grants per account; revoking frees a slot', async () => {
  const tarn = await newUser();
  const grants = [];
  for (let i = 0; i < 10; i++) grants.push(await tarn.createAgentGrant());
  let threw = null;
  try { await tarn.createAgentGrant(); } catch (e) { threw = e; }
  assert(threw && (threw.name === 'TarnRateLimitError' || /429/.test(threw.message)), `11th: ${threw?.message}`);
  await tarn.revokeAgentGrant(grants[0].grant_id);
  await tarn.createAgentGrant();
  assertEq((await tarn.listAgentGrants()).filter((g) => g.revoked_at == null).length, 10, 'active grants');
});

await test('batchCreate idempotency key: a retry returns the same txids', async () => {
  const tarn = await newUser();
  const idempotencyKey = `agent-it-${crypto.randomUUID()}`;
  const items = [{ n: 1 }, { n: 2 }];
  const first = await tarn.batchCreate('agent-it-notes', items, undefined, { idempotencyKey });
  const retry = await tarn.batchCreate('agent-it-notes', items, undefined, { idempotencyKey });
  assertEq(retry.map((r) => r.txid), first.map((r) => r.txid), 'same txids');
});

await test('batchDelete tombstones entries; a Ref owned by another account is refused', async () => {
  const tarn = await newUser();
  const created = await tarn.batchCreate('agent-it-notes', [{ n: 1 }, { n: 2 }]);
  const del = await tarn.batchDelete('agent-it-notes', created.map((c) => ({ txid: c.txid })));
  assertEq(del.length, 2, 'two tombstones');
  assertEq((await tarn.getEntries('agent-it-notes')).length, 0, 'entries resolved as deleted');

  const other = await newUser();
  const [victim] = await other.batchCreate('agent-it-notes', [{ n: 3 }]);
  let threw = null;
  try { await tarn.batchDelete('agent-it-notes', [{ txid: victim.txid }]); } catch (e) { threw = e; }
  assert(threw && /404|not found/i.test(threw.message), `cross-account tombstone: ${threw?.message}`);
  assertEq((await other.getEntries('agent-it-notes')).length, 1, 'victim entry intact');
});

console.log(`\n${passed} passed, ${failed} failed`);
if (failures.length > 0) {
  console.log('\nFailures:');
  for (const f of failures) console.log(`  - ${f.name}: ${f.err.message}`);
}
process.exit(failed > 0 ? 1 : 0);
