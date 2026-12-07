// Agent write access (protocol §11) — SDK end to end.
//
// A real TarnClient talks to the REAL worker in-process: only the
// registration handshake is scripted (to skip Argon2/ECDSA account setup);
// every other request — agent-grant endpoints, the encrypted
// tarn-agent-grants-v1 record writes and reads, batch writes — is routed to
// worker.fetch backed by SQLite D1 + in-memory KV. Fresh state per test.
//
// Run: node --import tsx --test tests/unit/client-agent-grants.test.js
//   or via the umbrella: npm run test:unit

import { describe, it, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';

import worker from '../../api/src/worker.js';
import { signJWT, _resetHMACKey } from '../../api/src/auth.js';
import { _resetGrantCache } from '../../api/src/agent-grants.js';
import { SqliteD1, MemoryKV } from '../helpers/d1-sqlite.mjs';
import { TarnClient } from '../../client/src/tarn.js';
import { Collection } from '../../client/src/collections/collection.js';
import { defineSchema } from '../../client/src/schema/index.js';
import {
  AgentSubmitError,
  getAgentKeyStatus,
  parseAgentKey,
  sealAgentItem,
  submitAgentItems,
} from '../../client/src/agent-seal.js';

const JWT_SECRET = btoa('client-agent-grants-test-secret-0123456789ab');
const APP = 'bookish';
const DLK = 'd'.repeat(64);
const API = 'http://localhost';
const PASSWORD = 'agent-grants-pass-2026';

const originalFetch = globalThis.fetch;
const originalWarn = console.warn;
const ctx = { waitUntil(p) { Promise.resolve(p).catch(() => {}); } };

let env;
let scripted;   // queued responses consumed before routing to the worker
let calls;      // every request the SDK made: { url, method, headers }
let failNext;   // optional (url, method) => Response|null override

function toWorker(url, opts = {}) {
  const headers = new Headers(opts.headers || {});
  headers.set('CF-Connecting-IP', '127.0.0.1');
  return worker.fetch(new Request(url, { method: opts.method || 'GET', headers, body: opts.body }), env, ctx);
}

beforeEach(() => {
  _resetGrantCache();
  _resetHMACKey();
  env = {
    DB: new SqliteD1(),
    RATE_KV: new MemoryKV(),
    AUTH_KV: new MemoryKV(),
    JWT_SECRET,
    APP_SIGNING_KEY: '44'.repeat(32),
    TARN_SKIP_TURBO: 'true',
  };
  env.DB.sql(
    `INSERT INTO accounts (credential_lookup_key, public_key, data_lookup_key, wrapped_data_key, rules_json, created_at)
     VALUES ('cred', 'pk', ?, 'wdk', '[]', 0)`,
    DLK,
  );
  scripted = [];
  calls = [];
  failNext = null;
  console.warn = (...args) => {
    if (String(args[0]).includes('TARN_SKIP_TURBO')) return;
    originalWarn(...args);
  };
  globalThis.fetch = async (url, opts = {}) => {
    const headers = opts.headers instanceof Headers ? Object.fromEntries(opts.headers) : { ...(opts.headers || {}) };
    calls.push({ url: String(url), method: opts.method || 'GET', headers });
    if (scripted.length > 0) {
      const next = scripted.shift();
      return new Response(next.body, { status: next.status, headers: { 'Content-Type': 'application/json' } });
    }
    const override = failNext?.(String(url), opts.method || 'GET');
    if (override) return override;
    return await toWorker(url, opts);
  };
});

afterEach(() => {
  globalThis.fetch = originalFetch;
  console.warn = originalWarn;
});

async function registeredClient() {
  const jwt = await signJWT({ sub: DLK, role: 'user', app: APP }, JWT_SECRET);
  scripted.push(
    { status: 201, body: JSON.stringify({ data_lookup_key: DLK }) },
    { status: 200, body: JSON.stringify({ nonce: 'a'.repeat(64) }) },
    { status: 200, body: JSON.stringify({ jwt }) },
  );
  const client = new TarnClient(API, APP);
  await client.register('agent-grants@example.com', PASSWORD, { recoveryAcknowledged: true });
  assert.equal(scripted.length, 0);
  calls = [];
  return client;
}

// Just enough IndexedDB for session-persistence.ts to store its wrapping key.
function memoryIndexedDB() {
  const stores = new Map();
  const request = (fn) => {
    const req = {};
    queueMicrotask(() => {
      req.result = fn();
      req.onsuccess?.();
    });
    return req;
  };
  const db = {
    objectStoreNames: { contains: (n) => stores.has(n) },
    createObjectStore: (n) => { stores.set(n, new Map()); },
    transaction: (n) => ({
      objectStore: () => {
        const s = stores.get(n);
        return {
          get: (id) => request(() => s.get(id)),
          put: (v, id) => request(() => { s.set(id, v); }),
          delete: (id) => request(() => { s.delete(id); }),
        };
      },
    }),
    close() {},
  };
  return {
    open() {
      const req = {};
      queueMicrotask(() => {
        req.result = db;
        req.onupgradeneeded?.();
        req.onsuccess?.();
      });
      return req;
    },
  };
}

const agentFetch = (url, init) => toWorker(url, init);
const text = (bytes) => new TextDecoder().decode(bytes);

describe('TarnClient agent grants — end to end against the real worker', () => {
  it('create → agent seals and submits → fetchPending opens → ack → empty', async () => {
    const client = await registeredClient();
    const grant = await client.createAgentGrant({ label: 'reading-list CLI' });

    assert.match(grant.agent_key, /^tarnak1\.[A-Za-z0-9_-]+$/);
    const key = parseAgentKey(grant.agent_key);
    assert.equal(key.grantId, grant.grant_id);
    assert.equal(key.app, APP);
    assert.equal(grant.label, 'reading-list CLI');

    // Agent side: only the agent key and the seal module.
    const items = [
      await sealAgentItem(grant.agent_key, 'book-1', JSON.stringify({ title: 'Dune' })),
      await sealAgentItem(grant.agent_key, 'book-2', JSON.stringify({ title: 'Emma' })),
    ];
    const sub = await submitAgentItems({ apiBase: API, agentKey: grant.agent_key, items, fetch: agentFetch });
    assert.equal(sub.accepted, 2);
    assert.equal(sub.duplicate, 0);

    const page = await client.fetchPendingAgentItems();
    assert.deepEqual(page.rejected, []);
    assert.equal(page.next_cursor, null);
    assert.deepEqual(
      page.items.map((i) => [i.grant_id, i.item_id, JSON.parse(text(i.plaintext)).title]),
      [[grant.grant_id, 'book-1', 'Dune'], [grant.grant_id, 'book-2', 'Emma']],
    );

    assert.equal(await client.ackAgentItems(page.items), 2);
    assert.deepEqual((await client.fetchPendingAgentItems()).items, []);

    const [info] = await client.listAgentGrants();
    assert.equal(info.grant_id, grant.grant_id);
    assert.equal(info.label, 'reading-list CLI');
    assert.equal(info.has_local_key, true);
    assert.equal(info.items_used, 2);
    assert.equal(info.waiting, 0);
  });

  it('the inbox private key round-trips through the encrypted record into a resumed session', async (t) => {
    const realIDB = globalThis.indexedDB;
    globalThis.indexedDB = memoryIndexedDB();
    t.after(() => { globalThis.indexedDB = realIDB; });

    const client = await registeredClient();
    const grant = await client.createAgentGrant();
    const blob = await client.serializeSession();

    await submitAgentItems({
      apiBase: API, agentKey: grant.agent_key, fetch: agentFetch,
      items: [await sealAgentItem(grant.agent_key, 'x1', 'from the agent')],
    });

    // A fresh instance has no cached record; it must load
    // tarn-agent-grants-v1 from the server, decrypt it and deserialize the key.
    const resumed = await TarnClient.resumeSession(API, APP, blob);
    assert.ok(resumed);
    const page = await resumed.fetchPendingAgentItems();
    assert.deepEqual(page.items.map((i) => text(i.plaintext)), ['from the agent']);

    // The record is stored encrypted: no private key, label or grant id in
    // the clear in the cache.
    const rows = env.DB.sql(
      `SELECT blob_data, tags_json FROM entries WHERE type = 'tarn-share-state' AND eid = 'tarn-agent-grants-v1'`,
    );
    assert.ok(rows.length >= 1);
    for (const r of rows) {
      assert.ok(r.blob_data && r.blob_data.length > 0, 'record blob is cached');
      const raw = Buffer.from(r.blob_data).toString('latin1');
      assert.ok(!raw.includes('inbox_priv'), 'record must be ciphertext');
      assert.ok(!raw.includes(grant.grant_id), 'grant id must not appear in plaintext');
    }
  });

  it('revoke removes the server grant, its waiting items, and the local key; the status check then fails with 403', async () => {
    const client = await registeredClient();
    const grant = await client.createAgentGrant({ label: 'temp' });
    await submitAgentItems({
      apiBase: API, agentKey: grant.agent_key, fetch: agentFetch,
      items: [await sealAgentItem(grant.agent_key, 'r1', 'x'), await sealAgentItem(grant.agent_key, 'r2', 'y')],
    });

    assert.deepEqual(
      await getAgentKeyStatus({ apiBase: API, agentKey: grant.agent_key, fetch: agentFetch }),
      { lifetime: 9998, daily: 2998, waiting: 4998, account_waiting: 1998 },
    );

    assert.deepEqual(await client.revokeAgentGrant(grant.grant_id), { revoked: true, deleted_items: 2 });
    assert.deepEqual((await client.fetchPendingAgentItems()).items, []);

    const statusErr = await getAgentKeyStatus({ apiBase: API, agentKey: grant.agent_key, fetch: agentFetch })
      .catch((e) => e);
    assert.ok(statusErr instanceof AgentSubmitError);
    assert.equal(statusErr.status, 403);

    const err = await submitAgentItems({
      apiBase: API, agentKey: grant.agent_key, fetch: agentFetch,
      items: [await sealAgentItem(grant.agent_key, 'r3', 'z')],
    }).catch((e) => e);
    assert.ok(err instanceof AgentSubmitError);
    assert.equal(err.status, 403);

    const [info] = await client.listAgentGrants();
    assert.ok(info.revoked_at > 0);
    assert.equal(info.has_local_key, false);
    assert.equal(info.label, null);

    // Retrying the revoke is safe.
    assert.deepEqual(await client.revokeAgentGrant(grant.grant_id), { revoked: true, deleted_items: 0 });
  });

  it('items that fail AAD verification or have no local key come back as rejected, not dropped', async () => {
    const client = await registeredClient();
    const grantA = await client.createAgentGrant();
    const grantB = await client.createAgentGrant();
    const keyA = parseAgentKey(grantA.agent_key);
    const keyB = parseAgentKey(grantB.agent_key);

    // Sealed for grant B (B's inbox key and AAD) but submitted with A's secret:
    // it is stored under A, and opening as A must fail.
    const crossGrant = await sealAgentItem(keyB, 'cross', 'misbound');
    // Sealed for item "other" but submitted as "renamed".
    const renamed = { ...(await sealAgentItem(keyA, 'other', 'misbound')), item_id: 'renamed' };
    const good = await sealAgentItem(keyA, 'good', 'fine');
    await submitAgentItems({ apiBase: API, agentKey: keyA, items: [crossGrant, renamed, good], fetch: agentFetch });

    // A grant created outside this SDK (raw API) has no local key.
    const raw = await toWorker(`${API}/api/v1/agent-grants`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${client._testJwt()}`, 'Content-Type': 'application/json' },
      body: '{}',
    });
    const rawGrant = await raw.json();
    const res = await toWorker(`${API}/api/v1/agent-inbox/${rawGrant.grant_id}/items`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${rawGrant.secret}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ items: [{ ...good, item_id: 'orphan' }] }),
    });
    assert.equal(res.status, 200);

    const page = await client.fetchPendingAgentItems();
    assert.deepEqual(page.items.map((i) => [i.item_id, text(i.plaintext)]), [['good', 'fine']]);
    assert.deepEqual(
      page.rejected.map((r) => [r.grant_id, r.item_id, r.reason]),
      [
        [grantA.grant_id, 'cross', 'open_failed'],
        [grantA.grant_id, 'renamed', 'open_failed'],
        [rawGrant.grant_id, 'orphan', 'no_local_key'],
      ],
    );
    assert.equal(await client.ackAgentItems(page.rejected), 3);
  });

  it('fetchPending filters by grant and pages with next_cursor', async () => {
    const client = await registeredClient();
    const g1 = await client.createAgentGrant();
    const g2 = await client.createAgentGrant();
    for (const [g, ids] of [[g1, ['a', 'b', 'c']], [g2, ['z']]]) {
      await submitAgentItems({
        apiBase: API, agentKey: g.agent_key, fetch: agentFetch,
        items: await Promise.all(ids.map((id) => sealAgentItem(g.agent_key, id, id))),
      });
    }
    const p1 = await client.fetchPendingAgentItems({ grantId: g1.grant_id, limit: 2 });
    assert.deepEqual(p1.items.map((i) => i.item_id), ['a', 'b']);
    assert.ok(p1.next_cursor != null);
    const p2 = await client.fetchPendingAgentItems({ grantId: g1.grant_id, limit: 2, after: p1.next_cursor });
    assert.deepEqual(p2.items.map((i) => i.item_id), ['c']);
    assert.equal(p2.next_cursor, null);
    await assert.rejects(client.fetchPendingAgentItems({ grant: 'x' }), /unknown/i);
  });

  it('fails closed: if the inbox key cannot be stored, the server grant is revoked and no key is returned', async () => {
    const client = await registeredClient();
    failNext = (url, method) => (
      method === 'POST' && url.endsWith('/api/v1/entries')
        ? new Response(JSON.stringify({ error: 'write denied' }), { status: 403 })
        : null
    );
    await assert.rejects(client.createAgentGrant(), /grant revoked/);
    failNext = null;

    const grants = env.DB.sql('SELECT revoked_at FROM agent_grants');
    assert.equal(grants.length, 1);
    assert.ok(grants[0].revoked_at > 0, 'orphaned server grant must be revoked');
  });

  it('the 11th active grant is refused with 429', async () => {
    const client = await registeredClient();
    for (let i = 0; i < 10; i++) await client.createAgentGrant();
    await assert.rejects(client.createAgentGrant(), (e) => e.name === 'TarnRateLimitError' || /429/.test(e.message));
    assert.equal(env.DB.sql('SELECT COUNT(*) AS n FROM agent_grants')[0].n, 10);
  });

  it('serializes concurrent creates so no grant key is lost from the record', async () => {
    const client = await registeredClient();
    const created = await Promise.all([1, 2, 3, 4].map((i) => client.createAgentGrant({ label: `g${i}` })));
    const list = await client.listAgentGrants();
    assert.equal(list.length, 4);
    assert.ok(list.every((g) => g.has_local_key), 'every grant key must survive concurrent record writes');
    assert.deepEqual(list.map((g) => g.label).sort(), ['g1', 'g2', 'g3', 'g4']);
    assert.deepEqual(new Set(list.map((g) => g.grant_id)), new Set(created.map((g) => g.grant_id)));
  });
});

// ============ batch create / delete through the SDK ============

function booksCollection(client) {
  const schema = defineSchema({
    appId: APP,
    version: 1,
    collections: {
      books: {
        primaryKey: 'id',
        fields: { id: { type: 'string', required: true }, title: { type: 'string', required: false } },
      },
    },
  });
  return new Collection({
    client, appId: APP, name: 'books', def: schema.collections.books, schemaVersion: schema.version,
  });
}

function batchCalls() {
  return calls.filter((c) => c.url.endsWith('/api/v1/entries/batch'));
}

function writeHits() {
  return env.DB.sql('SELECT COALESCE(SUM(count), 0) AS n FROM write_rate_limits')[0].n;
}

describe('batchCreate idempotency key and batchDelete', () => {
  it('Collection.batchCreate forwards opts.idempotencyKey; a retry with the same key returns the same txids', async () => {
    const client = await registeredClient();
    const books = booksCollection(client);
    const items = [{ id: 'b1', title: 'One' }, { id: 'b2', title: 'Two' }];

    const first = await books.batchCreate(items, { idempotencyKey: 'books-import-0001-key' });
    const retry = await books.batchCreate(items, { idempotencyKey: 'books-import-0001-key' });
    assert.deepEqual(batchCalls().map((c) => c.headers['X-Idempotency-Key']),
      ['books-import-0001-key', 'books-import-0001-key']);
    assert.deepEqual(retry, first);
    assert.equal(env.DB.sql(`SELECT COUNT(*) AS n FROM entries WHERE type = 'books'`)[0].n, 2);

    // Without a key, each call gets a fresh one.
    calls = [];
    await books.batchCreate([{ id: 'b3' }]);
    await books.batchCreate([{ id: 'b4' }]);
    const [k1, k2] = batchCalls().map((c) => c.headers['X-Idempotency-Key']);
    assert.ok(k1 && k2 && k1 !== k2);
  });

  it('advanced.entries.batchCreate forwards the idempotency key', async () => {
    const client = await registeredClient();
    const { AdvancedEntries } = await import('../../client/src/client/namespaces/advanced.js');
    const adv = new AdvancedEntries(client);
    await adv.batchCreate('notes', [{ n: 1 }], [], undefined, { idempotencyKey: 'advanced-batch-key-01' });
    assert.equal(batchCalls()[0].headers['X-Idempotency-Key'], 'advanced-batch-key-01');
  });

  it('Collection.batchDelete tombstones many records for one write hit', async () => {
    const client = await registeredClient();
    const books = booksCollection(client);
    await books.batchCreate([{ id: 'd1' }, { id: 'd2' }, { id: 'd3' }]);
    const before = writeHits();

    assert.equal(await books.batchDelete(['d1', 'd2', 'd2', 'missing']), 2);
    assert.equal(writeHits() - before, 1);
    assert.equal(batchCalls().length, 2);

    const live = (await books.list()).map((b) => b.id).sort();
    assert.deepEqual(live, ['d3']);
  });

  it('TarnClient.batchDelete sends one batch with the caller key and validates input', async () => {
    const client = await registeredClient();
    const [{ txid }] = await client.batchCreate('notes', [{ n: 1 }]);
    calls = [];
    const out = await client.batchDelete('notes', [{ txid }], { idempotencyKey: 'delete-notes-key-001' });
    assert.equal(out.length, 1);
    assert.equal(batchCalls()[0].headers['X-Idempotency-Key'], 'delete-notes-key-001');
    const row = env.DB.sql('SELECT tombstone_ref FROM entries WHERE is_tombstone = 1')[0];
    assert.equal(row.tombstone_ref, txid);

    await assert.rejects(client.batchDelete('notes', []), /non-empty/);
    await assert.rejects(
      client.batchDelete('notes', Array.from({ length: 26 }, () => ({ txid }))), /max 25/,
    );
    await assert.rejects(client.batchDelete('notes', [{ txid }], { idempotencyKy: 'x' }), /unknown/i);
  });
});
