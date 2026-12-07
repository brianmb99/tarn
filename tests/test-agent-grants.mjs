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
  getAgentKeyStatus,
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
  client.dlk = dataLookupKey;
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
  return execSync(`npx wrangler d1 execute tarn-api --local --json --command "${sql}"`, {
    cwd: new URL('../api', import.meta.url).pathname, stdio: 'pipe', timeout: 30000,
  }).toString();
}

function d1Rows(sql) {
  return JSON.parse(d1(sql))[0].results;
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
  assertEq(sub.remaining, { lifetime: 9998, daily: 2998, waiting: 998, account_waiting: 1998 }, 'remaining');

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

await test('8 KiB item: stored in D1 as an 8192-byte BLOB, fetched and opened intact; 8193 bytes is 413', async () => {
  const tarn = await newUser();
  const grant = await tarn.createAgentGrant();
  const ip = testIp();
  const big = await sealAgentItem(grant.agent_key, 'big', new Uint8Array(8176).fill(42));
  const sub = await submitAgentItems({ apiBase: API_BASE, agentKey: grant.agent_key, items: [big], fetch: agentFetch(ip) });
  assertEq(sub.accepted, 1, 'accepted');
  assertEq(
    d1Rows(`SELECT typeof(ct) AS t, length(ct) AS n FROM agent_inbox WHERE grant_id = '${grant.grant_id}'`),
    [{ t: 'blob', n: 8192 }], 'stored ciphertext',
  );
  const [item] = (await tarn.fetchPendingAgentItems()).items;
  assertEq([item.plaintext.length, item.plaintext[0]], [8176, 42], 'opened');

  const key = parseAgentKey(grant.agent_key);
  const over = { item_id: 'over', enc: big.enc, ct: Buffer.alloc(8193, 1).toString('base64url') };
  assertEq((await rawSubmit(ip, key.grantId, key.secret, [over])).status, 413, 'oversize');
});

await test('per-grant waiting cap stops one grant at 1,000; account cap stops the account at 2,000; ack frees space', async () => {
  const tarn = await newUser();
  const a = await tarn.createAgentGrant();
  const b = await tarn.createAgentGrant();
  const c = await tarn.createAgentGrant();
  const fill = async (grant, tag) => {
    const fetchG = agentFetch(testIp());
    for (let chunk = 0; chunk < 10; chunk++) {
      const items = await Promise.all(Array.from({ length: 100 }, (_, i) =>
        sealAgentItem(grant.agent_key, `${tag}-${chunk}-${i}`, 'x')));
      const r = await submitAgentItems({ apiBase: API_BASE, agentKey: grant.agent_key, items, fetch: fetchG });
      assertEq(r.accepted, 100, `${tag} chunk ${chunk}`);
    }
  };

  // One grant is stopped at 1,000 while the account still has room.
  await fill(a, 'a');
  const optsA = { apiBase: API_BASE, agentKey: a.agent_key, fetch: agentFetch(testIp()) };
  const grantErr = await submitAgentItems({ ...optsA, items: [await sealAgentItem(a.agent_key, 'a-more', 'y')] })
    .catch((e) => e);
  assert(grantErr instanceof AgentSubmitError, 'expected AgentSubmitError');
  assertEq([grantErr.status, grantErr.body.cap, grantErr.body.accepted], [429, 'waiting', 0], 'per-grant cap');
  assertEq(grantErr.body.remaining, { lifetime: 9000, daily: 2000, waiting: 0, account_waiting: 1000 }, 'account has room');

  // A second grant takes the account to 2,000; a third is stopped by the account cap.
  await fill(b, 'b');
  const optsC = { apiBase: API_BASE, agentKey: c.agent_key, fetch: agentFetch(testIp()) };
  const err = await submitAgentItems({ ...optsC, items: [await sealAgentItem(c.agent_key, 'c1', 'y')] })
    .catch((e) => e);
  assert(err instanceof AgentSubmitError, 'expected AgentSubmitError');
  assertEq([err.status, err.body.cap, err.body.accepted], [429, 'account_waiting', 0], 'account cap');
  assertEq(err.body.remaining, { lifetime: 10000, daily: 3000, waiting: 1000, account_waiting: 0 }, 'remaining');
  assertEq((await getAgentKeyStatus(optsC)).account_waiting, 0, 'status check at the cap');

  const page = await tarn.fetchPendingAgentItems({ limit: 5 });
  assertEq(await tarn.ackAgentItems(page.items), 5, 'acked');
  const ok = await submitAgentItems({ ...optsC, items: [await sealAgentItem(c.agent_key, 'c1', 'y')] });
  assertEq([ok.accepted, ok.remaining.account_waiting], [1, 4], 'freed');
});

await test('empty submit: status check returns remaining, writes nothing; 403 once revoked', async () => {
  const tarn = await newUser();
  const grant = await tarn.createAgentGrant();
  const opts = { apiBase: API_BASE, agentKey: grant.agent_key, fetch: agentFetch(testIp()) };
  await submitAgentItems({ ...opts, items: [await sealAgentItem(grant.agent_key, 's1', 'x')] });
  const before = d1Rows(`SELECT items_used, day_count, last_used_at FROM agent_grants WHERE grant_id = '${grant.grant_id}'`);

  const r = await submitAgentItems({ ...opts, items: [] });
  assertEq(r, {
    accepted: 0, duplicate: 0,
    remaining: { lifetime: 9999, daily: 2999, waiting: 999, account_waiting: 1999 },
  }, 'empty submit');
  assertEq(await getAgentKeyStatus(opts), r.remaining, 'getAgentKeyStatus');
  assertEq(
    d1Rows(`SELECT items_used, day_count, last_used_at FROM agent_grants WHERE grant_id = '${grant.grant_id}'`),
    before, 'grant row unchanged',
  );

  await tarn.revokeAgentGrant(grant.grant_id);
  const key = parseAgentKey(grant.agent_key);
  const res = await rawSubmit(testIp(), key.grantId, key.secret, []);
  assertEq([res.status, res.text], [403, '{"error":"forbidden"}'], 'revoked status check');
  const wrong = await rawSubmit(testIp(), key.grantId, 'A'.repeat(43), []);
  assertEq(wrong.status, 403, 'wrong secret status check');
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

await test('batchCreate resume: resending the same 25-item group with the same key returns the same txids, no new rows or write hits', async () => {
  const tarn = await newUser();
  const idempotencyKey = `agent-it-${crypto.randomUUID()}`;
  const items = Array.from({ length: 25 }, (_, n) => ({ n }));
  const writeHits = () => d1Rows(
    `SELECT COALESCE(SUM(count), 0) AS n FROM write_rate_limits WHERE instr(key, 'write:${tarn.dlk}:') = 1`,
  )[0].n;
  const rows = () => d1Rows(`SELECT COUNT(*) AS n FROM entries WHERE lookup_key = '${tarn.dlk}' AND type = 'agent-it-notes'`)[0].n;

  const first = await tarn.batchCreate('agent-it-notes', items, undefined, { idempotencyKey });
  const hits = writeHits();
  const retry = await tarn.batchCreate('agent-it-notes', items, undefined, { idempotencyKey });
  assertEq(retry.map((r) => r.txid), first.map((r) => r.txid), 'same txids');
  assertEq(rows(), 25, 'no duplicate rows');
  assertEq(writeHits(), hits, 'retry is not charged a write hit');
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
