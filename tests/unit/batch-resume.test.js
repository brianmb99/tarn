// Batch resume: a client retry resends the exact same stored group of up to
// 25 entries with the same X-Idempotency-Key (the Bookish ingest pattern).
//
// Drives the REAL worker fetch handler against a real SQLite-backed D1 (all
// migrations applied) with a scripted Turbo endpoint, and asserts that a
// retry — after a lost response or after a mid-batch upload failure —
// returns the same result, writes no duplicate entry rows, re-uploads
// nothing that already landed, and costs no extra write-rate-limit hit.
//
// Run: node --import tsx --test tests/unit/batch-resume.test.js
//   or via the umbrella: npm run test:unit

import { describe, it, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';

import worker from '../../api/src/worker.js';
import { signJWT, _resetHMACKey } from '../../api/src/auth.js';
import { SqliteD1, MemoryKV } from '../helpers/d1-sqlite.mjs';

const JWT_SECRET = btoa('batch-resume-unit-test-secret-0123456789abcd');
const APP = 'bookish';
const DLK = 'd'.repeat(64);
const BASE = 'http://localhost';
const TURBO_UPLOAD_URL = 'https://upload.ardrive.io/v1/tx/ethereum';
const MAX_WRITES_PER_HOUR = 100;

const ctx = { waitUntil(p) { Promise.resolve(p).catch(() => {}); } };
const originalFetch = globalThis.fetch;
let env;

beforeEach(() => {
  _resetHMACKey();
  // No TARN_SKIP_TURBO: uploads go through the scripted interceptor below.
  env = {
    DB: new SqliteD1(),
    RATE_KV: new MemoryKV(),
    AUTH_KV: new MemoryKV(),
    JWT_SECRET,
    APP_SIGNING_KEY: '33'.repeat(32),
  };
  env.DB.sql(
    `INSERT INTO accounts (credential_lookup_key, public_key, data_lookup_key, wrapped_data_key, rules_json, created_at)
     VALUES ('cred', 'pk', ?, 'wdk', '[]', 0)`,
    DLK,
  );
});

afterEach(() => { globalThis.fetch = originalFetch; });

/** Scripted Turbo: outcomes[i] ('ok' | 'fail') decides upload i; the last outcome repeats. */
function turbo(outcomes) {
  const calls = { count: 0 };
  globalThis.fetch = async (url) => {
    if (String(url) !== TURBO_UPLOAD_URL) throw new Error(`unexpected fetch: ${url}`);
    const outcome = outcomes[Math.min(calls.count, outcomes.length - 1)];
    calls.count += 1;
    if (outcome === 'fail') return new Response('turbo down', { status: 503 });
    return new Response(JSON.stringify({ id: 'turbo-accepted' }), { status: 200 });
  };
  return calls;
}

function okThenFail(okCount) {
  return [...Array(okCount).fill('ok'), 'fail'];
}

async function postBatch(body, idemKey) {
  const jwt = await signJWT({ sub: DLK, role: 'user', app: APP }, JWT_SECRET);
  const res = await worker.fetch(new Request(`${BASE}/api/v1/entries/batch`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${jwt}`,
      'Content-Type': 'application/json',
      'CF-Connecting-IP': '127.0.0.1',
      'X-Idempotency-Key': idemKey,
    },
    body: JSON.stringify(body),
  }), env, ctx);
  const text = await res.text();
  return { status: res.status, body: JSON.parse(text), text };
}

function tags(extra) {
  return [{ name: 'App', value: APP }, { name: 'Type', value: 'books' }, { name: 'Lk', value: DLK }, ...extra];
}

/** The stored group a client resends verbatim: 25 entries, each with its own Eid. */
function storedGroup(n = 25) {
  return {
    entries: Array.from({ length: n }, (_, i) => ({
      data: btoa(`ciphertext-${i}`),
      tags: tags([{ name: 'Eid', value: `eid-${i}` }]),
    })),
  };
}

function writeHits() {
  return env.DB.sql('SELECT COALESCE(SUM(count), 0) AS n FROM write_rate_limits')[0].n;
}

function liveRows() {
  return env.DB.sql(
    'SELECT txid, eid FROM entries WHERE lookup_key = ? AND is_tombstone = 0 ORDER BY eid', DLK,
  );
}

function exhaustWriteLimit() {
  env.DB.sql('UPDATE write_rate_limits SET count = ?', MAX_WRITES_PER_HOUR);
}

describe('batch resume: same stored group, same idempotency key', () => {
  it('a retry after a lost response returns the identical result with no new rows, uploads or write hits', async () => {
    const group = storedGroup();
    const key = 'ingest-chunk-0001-lost-response';

    const t1 = turbo(['ok']);
    const first = await postBatch(group, key);
    assert.equal(first.status, 200, first.text);
    assert.equal(first.body.count, 25);
    assert.equal(t1.count, 25);
    assert.equal(writeHits(), 1);
    assert.equal(liveRows().length, 25);

    // Response lost; the client resends the same group with the same key.
    const t2 = turbo(['ok']);
    const retry = await postBatch(group, key);
    assert.equal(retry.status, 200);
    assert.equal(retry.text, first.text, 'byte-identical stored response');
    assert.equal(t2.count, 0, 'nothing re-uploaded');
    assert.equal(writeHits(), 1, 'retry is not charged a second write hit');
    assert.equal(liveRows().length, 25, 'no duplicate rows');
  });

  it('a retry is answered from the stored result even when the write rate limit is exhausted', async () => {
    const group = storedGroup();
    const key = 'ingest-chunk-0002-rate-limited';
    turbo(['ok']);
    const first = await postBatch(group, key);
    assert.equal(first.status, 200);

    exhaustWriteLimit();
    const fresh = await postBatch(storedGroup(1), 'ingest-chunk-0002-new-work');
    assert.equal(fresh.status, 429, 'new work is still rate limited');

    const retry = await postBatch(group, key);
    assert.equal(retry.status, 200);
    assert.equal(retry.text, first.text);
  });

  it('a retry after a mid-batch failure resumes: landed entries keep their txids, no duplicates, one write hit', async () => {
    const group = storedGroup();
    const key = 'ingest-chunk-0003-partial-failure';

    // Attempt 1: entries 0-9 land, entry 10's upload fails.
    const t1 = turbo(okThenFail(10));
    const partial = await postBatch(group, key);
    assert.equal(partial.status, 502);
    assert.equal(partial.body.status, 'partial');
    assert.equal(partial.body.failedAt, 10);
    assert.equal(partial.body.entries.length, 10);
    assert.equal(t1.count, 11);
    assert.equal(liveRows().length, 10);
    assert.equal(writeHits(), 1);
    const landed = partial.body.entries.map((e) => e.txid);

    // Attempt 2: the same stored group under the same key, while the write
    // rate limit is exhausted — a resume is not new work and isn't charged.
    exhaustWriteLimit();
    const hitsBefore = writeHits();
    const t2 = turbo(['ok']);
    const resumed = await postBatch(group, key);
    assert.equal(resumed.status, 200, resumed.text);
    assert.equal(resumed.body.count, 25);
    assert.equal(t2.count, 15, 'only the 15 un-landed entries are uploaded');
    assert.deepEqual(resumed.body.entries.slice(0, 10).map((e) => e.txid), landed);
    assert.equal(writeHits(), hitsBefore, 'resume costs no write hit');

    const rows = liveRows();
    assert.equal(rows.length, 25, 'exactly one row per entry');
    assert.equal(new Set(rows.map((r) => r.eid)).size, 25);
    assert.deepEqual(
      new Set(rows.map((r) => r.txid)),
      new Set(resumed.body.entries.map((e) => e.txid)),
    );

    // Attempt 3: the response to attempt 2 was lost too.
    const t3 = turbo(['ok']);
    const replay = await postBatch(group, key);
    assert.equal(replay.status, 200);
    assert.equal(replay.text, resumed.text);
    assert.equal(t3.count, 0);
    assert.equal(liveRows().length, 25);
  });

  it('repeated partial failures keep resuming from the furthest landed entry', async () => {
    const group = storedGroup();
    const key = 'ingest-chunk-0004-two-partials';

    turbo(okThenFail(5));
    const p1 = await postBatch(group, key);
    assert.equal(p1.body.failedAt, 5);

    const t2 = turbo(okThenFail(7));
    const p2 = await postBatch(group, key);
    assert.equal(p2.status, 502);
    assert.equal(p2.body.failedAt, 12);
    assert.equal(t2.count, 8);
    assert.deepEqual(p2.body.entries.slice(0, 5), p1.body.entries);

    const t3 = turbo(['ok']);
    const done = await postBatch(group, key);
    assert.equal(done.status, 200);
    assert.equal(t3.count, 13);
    assert.deepEqual(done.body.entries.slice(0, 12), p2.body.entries);
    assert.equal(liveRows().length, 25);
    assert.equal(writeHits(), 1);
  });

  it('a tombstone batch retried after a partial failure writes each tombstone once', async () => {
    turbo(['ok']);
    const created = await postBatch(storedGroup(3), 'tombstone-resume-create-0001');
    const txids = created.body.entries.map((e) => e.txid);
    const hitsBefore = writeHits();

    const tombGroup = {
      entries: txids.map((txid) => ({
        data: btoa('tombstone'),
        tags: tags([{ name: 'Op', value: 'tombstone' }, { name: 'Ref', value: txid }]),
      })),
    };
    const key = 'tombstone-resume-delete-0001';
    turbo(okThenFail(1));
    const partial = await postBatch(tombGroup, key);
    assert.equal(partial.body.failedAt, 1);

    const t2 = turbo(['ok']);
    const resumed = await postBatch(tombGroup, key);
    assert.equal(resumed.status, 200, resumed.text);
    assert.equal(t2.count, 2);
    assert.equal(writeHits() - hitsBefore, 1);

    const refs = env.DB.sql(
      'SELECT tombstone_ref FROM entries WHERE is_tombstone = 1 AND lookup_key = ? ORDER BY tombstone_ref', DLK,
    ).map((r) => r.tombstone_ref);
    assert.deepEqual(refs, [...txids].sort());
  });
});
