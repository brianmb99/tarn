// Agent write access (protocol §11) — server + seal primitives.
//
// Drives the REAL worker fetch handler against a real SQLite-backed D1 (all
// migrations applied, batch() transactional) and an in-memory KV. Every test
// gets a fresh database, KV and grant cache, so caps, the per-IP bad-auth
// limiter and write rate limits never leak between tests.
//
// Run: node --import tsx --test tests/unit/agent-grants.test.js
//   or via the umbrella: npm run test:unit

import { describe, it, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';

import worker from '../../api/src/worker.js';
import { signJWT, _resetHMACKey } from '../../api/src/auth.js';
import { _resetGrantCache, utcDay } from '../../api/src/agent-grants.js';
import { SqliteD1, MemoryKV } from '../helpers/d1-sqlite.mjs';
import {
  AGENT_KEY_PREFIX,
  AgentKeyError,
  AgentSubmitError,
  bytesToBase64Url,
  base64UrlToBytesStrict,
  buildAgentItemAAD,
  encodeAgentKey,
  generateInboxKeyPair,
  openAgentItem,
  parseAgentKey,
  sealAgentItem,
  submitAgentItems,
  getAgentKeyStatus,
} from '../../client/src/agent-seal.js';

const JWT_SECRET = btoa('agent-grants-unit-test-secret-0123456789abcdef');
const APP = 'bookish';
const DLK_A = 'a'.repeat(64);
const DLK_B = 'b'.repeat(64);
const FULL = { lifetime: 10000, daily: 3000, waiting: 1000, account_waiting: 2000 };
const BASE = 'http://localhost';

let env;
const ctx = { waitUntil(p) { Promise.resolve(p).catch(() => {}); } };

const originalWarn = console.warn;

beforeEach(() => {
  _resetGrantCache();
  _resetHMACKey();
  env = {
    DB: new SqliteD1(),
    RATE_KV: new MemoryKV(),
    AUTH_KV: new MemoryKV(),
    JWT_SECRET,
    APP_SIGNING_KEY: '33'.repeat(32),
    TARN_SKIP_TURBO: 'true',
  };
  // TARN_SKIP_TURBO logs a warning per request; keep test output readable.
  console.warn = (...args) => {
    if (String(args[0]).includes('TARN_SKIP_TURBO')) return;
    originalWarn(...args);
  };
});

afterEach(() => {
  console.warn = originalWarn;
});

// ============ helpers ============

async function userJwt(dlk = DLK_A, app = APP) {
  return await signJWT({ sub: dlk, role: 'user', app }, JWT_SECRET);
}

async function call(method, path, { jwt, bearer, body, rawBody, ip = '198.51.100.7', headers = {} } = {}) {
  const h = { 'CF-Connecting-IP': ip, ...headers };
  if (jwt) h.Authorization = `Bearer ${jwt}`;
  if (bearer !== undefined) h.Authorization = bearer;
  let reqBody;
  if (rawBody !== undefined) reqBody = rawBody;
  else if (body !== undefined) {
    reqBody = JSON.stringify(body);
    h['Content-Type'] = 'application/json';
  }
  const res = await worker.fetch(new Request(BASE + path, { method, headers: h, body: reqBody }), env, ctx);
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* non-JSON */ }
  return { status: res.status, body: json, text, headers: res.headers };
}

/** Routes an agent-side fetch into the worker under test. */
function agentFetch(ip = '198.51.100.7') {
  return async (url, init) => {
    const headers = new Headers(init?.headers);
    headers.set('CF-Connecting-IP', ip);
    return await worker.fetch(new Request(url, { ...init, headers }), env, ctx);
  };
}

/** Create a server grant plus a client-side inbox keypair; returns everything a test needs. */
async function newGrant({ dlk = DLK_A, app = APP, expires_at } = {}) {
  const jwt = await userJwt(dlk, app);
  const res = await call('POST', '/api/v1/agent-grants', {
    jwt, body: expires_at === undefined ? {} : { expires_at },
  });
  assert.equal(res.status, 201, `create grant: ${res.text}`);
  const kp = await generateInboxKeyPair();
  const agentKey = encodeAgentKey({
    grantId: res.body.grant_id, secret: res.body.secret, inboxPublicKey: kp.publicKey, app,
  });
  return { jwt, grantId: res.body.grant_id, secret: res.body.secret, kp, agentKey, created: res.body };
}

async function sealMany(agentKey, ids, text = (id) => `payload ${id}`) {
  return await Promise.all(ids.map((id) => sealAgentItem(agentKey, id, text(id))));
}

function submitRaw(grantId, secret, items, opts = {}) {
  return call('POST', `/api/v1/agent-inbox/${grantId}/items`, {
    bearer: `Bearer ${secret}`, body: { items }, ...opts,
  });
}

function setGrant(grantId, cols) {
  const keys = Object.keys(cols);
  env.DB.sql(
    `UPDATE agent_grants SET ${keys.map((k) => `${k} = ?`).join(', ')} WHERE grant_id = ?`,
    ...keys.map((k) => cols[k]), grantId,
  );
}

function seedWaiting(grantId, dlk, n, app = APP) {
  env.DB.sql(
    `WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < ?)
     INSERT INTO agent_inbox (grant_id, dlk, app, item_id, enc, ct, received_at)
     SELECT ?, ?, ?, 'seed-' || x, zeroblob(32), zeroblob(16), 0 FROM c`,
    n, grantId, dlk, app,
  );
}

function grantRow(grantId) {
  return env.DB.sql('SELECT * FROM agent_grants WHERE grant_id = ?', grantId)[0];
}

function waitingCount(grantId) {
  return env.DB.sql('SELECT COUNT(*) AS n FROM agent_inbox WHERE grant_id = ?', grantId)[0].n;
}

function accountWaiting(dlk) {
  return env.DB.sql('SELECT COUNT(*) AS n FROM agent_inbox WHERE dlk = ?', dlk)[0].n;
}

function randomB64u(n) {
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return bytesToBase64Url(b);
}

// ============ agent key format ============

describe('agent key format (tarnak1.)', () => {
  it('round-trips grant_id, secret, inbox_pub and app with the documented layout', async () => {
    const kp = await generateInboxKeyPair();
    const key = {
      grantId: randomB64u(16), secret: randomB64u(32), inboxPublicKey: kp.publicKey, app: 'bøøkish-ü',
    };
    const encoded = encodeAgentKey(key);
    assert.ok(encoded.startsWith(AGENT_KEY_PREFIX));

    const raw = base64UrlToBytesStrict(encoded.slice(AGENT_KEY_PREFIX.length));
    const appBytes = new TextEncoder().encode(key.app);
    assert.equal(raw.length, 81 + appBytes.length);
    assert.equal(bytesToBase64Url(raw.subarray(0, 16)), key.grantId);
    assert.equal(bytesToBase64Url(raw.subarray(16, 48)), key.secret);
    assert.deepEqual(raw.subarray(48, 80), kp.publicKey);
    assert.equal(raw[80], appBytes.length);
    assert.deepEqual(raw.subarray(81), appBytes);

    const parsed = parseAgentKey(encoded);
    assert.equal(parsed.grantId, key.grantId);
    assert.equal(parsed.secret, key.secret);
    assert.deepEqual(parsed.inboxPublicKey, kp.publicKey);
    assert.equal(parsed.app, key.app);
  });

  it('rejects unknown versions, wrong prefixes and wrong lengths', async () => {
    const kp = await generateInboxKeyPair();
    const good = encodeAgentKey({
      grantId: randomB64u(16), secret: randomB64u(32), inboxPublicKey: kp.publicKey, app: APP,
    });
    const body = good.slice(AGENT_KEY_PREFIX.length);
    const raw = base64UrlToBytesStrict(body);
    const enc = (bytes) => AGENT_KEY_PREFIX + bytesToBase64Url(bytes);

    const bad = {
      'version 2': 'tarnak2.' + body,
      'version 10': 'tarnak10.' + body,
      'version 0': 'tarnak0.' + body,
      'no prefix': body,
      'old underscore format': `tarnak1_${randomB64u(16)}_${randomB64u(32)}`,
      'padding': good + '=',
      'non-base64url char': good.slice(0, -1) + '+',
      'non-canonical trailing bits': AGENT_KEY_PREFIX + body.slice(0, -1)
        + (body.at(-1) === 'A' ? 'B' : String.fromCharCode(body.charCodeAt(body.length - 1) ^ 1)),
      'truncated one byte': enc(raw.subarray(0, raw.length - 1)),
      'one extra byte': enc(new Uint8Array([...raw, 0x61])),
      'app_len zero': enc(new Uint8Array([...raw.subarray(0, 80), 0])),
      'fixed part only': enc(raw.subarray(0, 81)),
      'invalid UTF-8 app': enc(new Uint8Array([...raw.subarray(0, 80), 2, 0xc3, 0x28])),
      'empty': '',
    };
    for (const [why, s] of Object.entries(bad)) {
      assert.throws(() => parseAgentKey(s), AgentKeyError, why);
    }
    assert.throws(() => parseAgentKey('tarnak2.' + body), /unsupported agent key version 2/);
  });

  it('refuses to encode wrong-size fields or an out-of-range app', async () => {
    const kp = await generateInboxKeyPair();
    const base = { grantId: randomB64u(16), secret: randomB64u(32), inboxPublicKey: kp.publicKey, app: APP };
    assert.throws(() => encodeAgentKey({ ...base, grantId: randomB64u(15) }), AgentKeyError);
    assert.throws(() => encodeAgentKey({ ...base, secret: randomB64u(31) }), AgentKeyError);
    assert.throws(() => encodeAgentKey({ ...base, inboxPublicKey: kp.publicKey.subarray(1) }), AgentKeyError);
    assert.throws(() => encodeAgentKey({ ...base, app: '' }), AgentKeyError);
    assert.throws(() => encodeAgentKey({ ...base, app: 'x'.repeat(256) }), AgentKeyError);
    assert.doesNotThrow(() => encodeAgentKey({ ...base, app: 'x'.repeat(255) }));
  });
});

// ============ HPKE seal / open ============

describe('HPKE seal/open and AAD binding', () => {
  it('private key survives serialize → base64url (grant record) → deserialize', async () => {
    const kp = await generateInboxKeyPair();
    assert.equal(kp.publicKey.length, 32);
    assert.equal(kp.privateKey.length, 32);
    const key = { grantId: randomB64u(16), secret: randomB64u(32), inboxPublicKey: kp.publicKey, app: APP };
    const sealed = await sealAgentItem(key, 'item-1', 'hello agent');

    // What the encrypted tarn-agent-grants-v1 record stores and reads back.
    const stored = JSON.parse(JSON.stringify({ inbox_priv: bytesToBase64Url(kp.privateKey) }));
    const restored = base64UrlToBytesStrict(stored.inbox_priv);

    const pt = await openAgentItem({
      inboxPrivateKey: restored, app: APP, grantId: key.grantId, itemId: 'item-1',
      enc: sealed.enc, ct: sealed.ct,
    });
    assert.equal(new TextDecoder().decode(pt), 'hello agent');

    // A key that sits at a non-zero offset in a larger buffer also works.
    const padded = new Uint8Array(40);
    padded.set(restored, 8);
    const pt2 = await openAgentItem({
      inboxPrivateKey: padded.subarray(8, 40), app: APP, grantId: key.grantId, itemId: 'item-1',
      enc: sealed.enc, ct: sealed.ct,
    });
    assert.equal(new TextDecoder().decode(pt2), 'hello agent');
  });

  it('AAD is length-prefixed app || grant_id || item_id', () => {
    const aad = buildAgentItemAAD('ab', 'g', 'xyz');
    assert.deepEqual([...aad], [0, 0, 0, 2, 97, 98, 0, 0, 0, 1, 103, 0, 0, 0, 3, 120, 121, 122]);
  });

  it('an item sealed for grant A / item X does not open as grant B, item Y, another app, or with another key', async () => {
    const kpA = await generateInboxKeyPair();
    const kpB = await generateInboxKeyPair();
    const grantA = randomB64u(16);
    const grantB = randomB64u(16);
    const keyA = { grantId: grantA, secret: randomB64u(32), inboxPublicKey: kpA.publicKey, app: APP };
    const sealed = await sealAgentItem(keyA, 'item-X', 'secret note');
    const open = (o) => openAgentItem({
      inboxPrivateKey: kpA.privateKey, app: APP, grantId: grantA, itemId: 'item-X',
      enc: sealed.enc, ct: sealed.ct, ...o,
    });

    assert.equal(new TextDecoder().decode(await open({})), 'secret note');
    await assert.rejects(open({ grantId: grantB }), 'grant B');
    await assert.rejects(open({ itemId: 'item-Y' }), 'item Y');
    await assert.rejects(open({ app: 'otherapp' }), 'other app');
    await assert.rejects(open({ inboxPrivateKey: kpB.privateKey }), 'grant B private key');

    const ctBytes = base64UrlToBytesStrict(sealed.ct);
    ctBytes[0] ^= 1;
    await assert.rejects(open({ ct: bytesToBase64Url(ctBytes) }), 'tampered ciphertext');

    // Swapping two items' ciphertexts (same grant) fails too.
    const other = await sealAgentItem(keyA, 'item-Y', 'other note');
    await assert.rejects(open({ enc: other.enc, ct: other.ct }), 'item Y ciphertext under item X');
  });

  it('enforces the 8 KiB ciphertext limit when sealing (8176 bytes of plaintext)', async () => {
    const kp = await generateInboxKeyPair();
    const key = { grantId: randomB64u(16), secret: randomB64u(32), inboxPublicKey: kp.publicKey, app: APP };
    const ok = await sealAgentItem(key, 'max', new Uint8Array(8176));
    assert.equal(base64UrlToBytesStrict(ok.ct).length, 8192);
    await assert.rejects(sealAgentItem(key, 'over', new Uint8Array(8177)), /exceeds 8176/);
    await assert.rejects(sealAgentItem(key, 'bad id!', 'x'), /itemId/);
  });
});

// ============ grant creation / secret handling ============

describe('POST /api/v1/agent-grants', () => {
  it('returns a 256-bit secret once and stores only its SHA-256', async () => {
    const g1 = await newGrant();
    const g2 = await newGrant();
    for (const g of [g1, g2]) {
      assert.equal(base64UrlToBytesStrict(g.secret).length, 32);
      assert.equal(base64UrlToBytesStrict(g.grantId).length, 16);
      assert.equal(g.created.app, APP);
      assert.deepEqual(g.created.caps, {
        lifetime_items: 10000, daily_items: 3000, waiting_items: 1000,
        account_waiting_items: 2000, items_per_request: 100, item_ciphertext_bytes: 8192,
      });
    }
    assert.notEqual(g1.secret, g2.secret);
    assert.notEqual(g1.grantId, g2.grantId);

    const row = grantRow(g1.grantId);
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', base64UrlToBytesStrict(g1.secret)));
    assert.equal(row.secret_hash, [...digest].map((b) => b.toString(16).padStart(2, '0')).join(''));
    for (const v of Object.values(row)) assert.ok(!String(v).includes(g1.secret), 'plaintext secret stored');

    const list = await call('GET', '/api/v1/agent-grants', { jwt: g1.jwt });
    assert.equal(list.status, 200);
    assert.ok(!list.text.includes(g1.secret), 'list must not return secrets');
    assert.ok(!list.text.includes('secret_hash'), 'list must not return hashes');
  });

  it('takes app from the JWT, ignoring any app in the body', async () => {
    const jwt = await userJwt();
    const res = await call('POST', '/api/v1/agent-grants', { jwt, body: { app: 'evil' } });
    assert.equal(res.status, 201);
    assert.equal(grantRow(res.body.grant_id).app, APP);
  });

  it('rejects unauthenticated, app-role and app-less tokens', async () => {
    assert.equal((await call('POST', '/api/v1/agent-grants', { body: {} })).status, 401);
    const appJwt = await signJWT({ sub: 'bookish', role: 'app' }, JWT_SECRET);
    assert.equal((await call('POST', '/api/v1/agent-grants', { jwt: appJwt, body: {} })).status, 401);
    const noApp = await signJWT({ sub: DLK_A, role: 'user' }, JWT_SECRET);
    assert.equal((await call('POST', '/api/v1/agent-grants', { jwt: noApp, body: {} })).status, 401);
  });

  it('validates expires_at', async () => {
    const jwt = await userJwt();
    const now = Math.floor(Date.now() / 1000);
    for (const expires_at of [now - 1, now + 11 * 365 * 86400, 1.5, 'tomorrow']) {
      const res = await call('POST', '/api/v1/agent-grants', { jwt, body: { expires_at } });
      assert.equal(res.status, 400, `expires_at=${expires_at}`);
    }
    const ok = await call('POST', '/api/v1/agent-grants', { jwt, body: { expires_at: now + 3600 } });
    assert.equal(ok.status, 201);
    assert.equal(ok.body.expires_at, now + 3600);
  });

  it('caps an account at 10 active grants; revoked and expired grants free a slot', async () => {
    const grants = [];
    for (let i = 0; i < 10; i++) grants.push(await newGrant());
    const jwt = grants[0].jwt;

    const eleventh = await call('POST', '/api/v1/agent-grants', { jwt, body: {} });
    assert.equal(eleventh.status, 429);
    assert.equal(eleventh.body.active, 10);
    assert.equal(eleventh.body.max, 10);

    // Another account is unaffected.
    await newGrant({ dlk: DLK_B });

    // Revoking one frees a slot.
    const rev = await call('DELETE', `/api/v1/agent-grants/${grants[0].grantId}`, { jwt });
    assert.equal(rev.status, 200);
    await newGrant();
    assert.equal((await call('POST', '/api/v1/agent-grants', { jwt, body: {} })).status, 429);

    // An expired grant no longer counts.
    setGrant(grants[1].grantId, { expires_at: Math.floor(Date.now() / 1000) - 1 });
    await newGrant();
    assert.equal((await call('POST', '/api/v1/agent-grants', { jwt, body: {} })).status, 429);
  });

  it('concurrent creates never exceed 10 active grants', async () => {
    const jwt = await userJwt();
    const results = await Promise.all(
      Array.from({ length: 15 }, () => call('POST', '/api/v1/agent-grants', { jwt, body: {} })),
    );
    assert.equal(results.filter((r) => r.status === 201).length, 10);
    assert.equal(results.filter((r) => r.status === 429).length, 5);
    assert.equal(env.DB.sql('SELECT COUNT(*) AS n FROM agent_grants WHERE dlk = ?', DLK_A)[0].n, 10);
  });
});

// ============ round trip ============

describe('agent round trip', () => {
  it('create → agent seals + submits → user fetches, opens, acks → inbox empty', async () => {
    const g = await newGrant();
    const items = await sealMany(g.agentKey, ['note-1', 'note-2'], (id) => `{"text":"hello from ${id}"}`);
    const sub = await submitAgentItems({ apiBase: BASE, agentKey: g.agentKey, items, fetch: agentFetch() });
    assert.deepEqual(sub, {
      accepted: 2, duplicate: 0,
      remaining: { lifetime: 9998, daily: 2998, waiting: 998, account_waiting: 1998 },
    });

    const page = await call('GET', '/api/v1/agent-inbox', { jwt: g.jwt });
    assert.equal(page.status, 200);
    assert.equal(page.body.items.length, 2);
    assert.equal(page.body.next_cursor, null);
    const opened = [];
    for (const it of page.body.items) {
      assert.equal(it.grant_id, g.grantId);
      const pt = await openAgentItem({
        inboxPrivateKey: g.kp.privateKey, app: APP, grantId: it.grant_id, itemId: it.item_id,
        enc: it.enc, ct: it.ct,
      });
      opened.push([it.item_id, new TextDecoder().decode(pt)]);
    }
    assert.deepEqual(opened, [
      ['note-1', '{"text":"hello from note-1"}'],
      ['note-2', '{"text":"hello from note-2"}'],
    ]);

    const ack = await call('POST', '/api/v1/agent-inbox/ack', {
      jwt: g.jwt, body: { items: page.body.items.map((i) => ({ grant_id: i.grant_id, item_id: i.item_id })) },
    });
    assert.deepEqual(ack.body, { deleted: 2 });
    const after = await call('GET', '/api/v1/agent-inbox', { jwt: g.jwt });
    assert.deepEqual(after.body.items, []);

    // Acked items freed the waiting cap but still count against lifetime/daily.
    const list = await call('GET', '/api/v1/agent-grants', { jwt: g.jwt });
    const info = list.body.grants.find((x) => x.grant_id === g.grantId);
    assert.equal(info.items_used, 2);
    assert.equal(info.items_today, 2);
    assert.equal(info.waiting, 0);
    assert.equal(info.revoked_at, null);
    assert.ok(info.last_used_at > 0);
  });

  it('paginates the inbox by seq cursor', async () => {
    const g = await newGrant();
    const ids = ['p1', 'p2', 'p3', 'p4', 'p5'];
    assert.equal((await submitRaw(g.grantId, g.secret, await sealMany(g.agentKey, ids))).status, 200);
    const seen = [];
    let after = 0;
    for (;;) {
      const page = await call('GET', `/api/v1/agent-inbox?limit=2&after=${after}`, { jwt: g.jwt });
      assert.equal(page.status, 200);
      seen.push(...page.body.items.map((i) => i.item_id));
      if (page.body.next_cursor == null) break;
      after = page.body.next_cursor;
    }
    assert.deepEqual(seen, ids);

    for (const q of ['limit=0', 'limit=201', 'limit=abc', 'after=-1', 'after=1.5', 'grant_id=nope']) {
      assert.equal((await call('GET', `/api/v1/agent-inbox?${q}`, { jwt: g.jwt })).status, 400, q);
    }
  });
});

// ============ agent auth ============

describe('agent auth: 401 / 403 / bad-auth limiter', () => {
  it('401 for a missing or malformed bearer', async () => {
    const g = await newGrant();
    const items = await sealMany(g.agentKey, ['x']);
    for (const bearer of [
      undefined, '', 'Basic abc', 'Bearer ', `Bearer ${g.secret}=`, `Bearer ${g.secret.slice(1)}`,
      `Bearer ${g.secret}A`, `Bearer ${'+'.repeat(43)}`, `bearer ${g.secret}`,
    ]) {
      const res = await call('POST', `/api/v1/agent-inbox/${g.grantId}/items`, {
        ...(bearer === undefined ? {} : { bearer }), body: { items },
      });
      assert.equal(res.status, 401, `bearer=${JSON.stringify(bearer)}`);
    }
    assert.equal(waitingCount(g.grantId), 0);
  });

  it('403 with an identical body for wrong secret, unknown, malformed-id, revoked and expired grants', async () => {
    const g = await newGrant();
    const revoked = await newGrant();
    const expired = await newGrant();
    await call('DELETE', `/api/v1/agent-grants/${revoked.grantId}`, { jwt: revoked.jwt });
    setGrant(expired.grantId, { expires_at: Math.floor(Date.now() / 1000) - 1 });
    const items = await sealMany(g.agentKey, ['x']);

    const cases = {
      'wrong secret': [g.grantId, randomB64u(32)],
      'unknown grant': [randomB64u(16), g.secret],
      'malformed grant id': ['not-a-grant', g.secret],
      'revoked grant': [revoked.grantId, revoked.secret],
      'expired grant': [expired.grantId, expired.secret],
    };
    const bodies = new Set();
    for (const [why, [grantId, secret]] of Object.entries(cases)) {
      const res = await submitRaw(grantId, secret, items);
      assert.equal(res.status, 403, why);
      bodies.add(res.text);
    }
    assert.deepEqual([...bodies], ['{"error":"forbidden"}']);
    assert.equal(env.DB.sql('SELECT COUNT(*) AS n FROM agent_inbox')[0].n, 0);
  });

  it('every 403 feeds the per-IP limiter; at 60 the IP gets 429 even with a valid secret', async () => {
    const g = await newGrant();
    const revoked = await newGrant();
    await call('DELETE', `/api/v1/agent-grants/${revoked.grantId}`, { jwt: revoked.jwt });
    const items = await sealMany(g.agentKey, ['x']);
    const ip = '203.0.113.9';

    for (let i = 0; i < 60; i++) {
      const [grantId, secret] = i % 3 === 0 ? [g.grantId, randomB64u(32)]
        : i % 3 === 1 ? [randomB64u(16), randomB64u(32)]
          : [revoked.grantId, revoked.secret];
      assert.equal((await submitRaw(grantId, secret, items, { ip })).status, 403, `attempt ${i}`);
    }

    const limited = await submitRaw(g.grantId, g.secret, items, { ip });
    assert.equal(limited.status, 429);
    assert.ok(Number(limited.headers.get('Retry-After')) > 0);
    assert.ok(limited.body.retry_after > 0);
    assert.equal(waitingCount(g.grantId), 0);

    // 401s don't count, and other IPs are unaffected.
    const other = await submitRaw(g.grantId, g.secret, items, { ip: '203.0.113.10' });
    assert.equal(other.status, 200);
  });

  it('a malformed bearer (401) does not consume the limiter', async () => {
    const g = await newGrant();
    const items = await sealMany(g.agentKey, ['x']);
    const ip = '203.0.113.20';
    for (let i = 0; i < 70; i++) {
      assert.equal((await call('POST', `/api/v1/agent-inbox/${g.grantId}/items`, {
        bearer: 'Bearer short', body: { items }, ip,
      })).status, 401);
    }
    assert.equal((await submitRaw(g.grantId, g.secret, items, { ip })).status, 200);
  });

  it('a revoked key stops writing immediately, even inside the grant-cache window', async () => {
    const g = await newGrant();
    assert.equal((await submitRaw(g.grantId, g.secret, await sealMany(g.agentKey, ['a']))).status, 200);
    // Simulate another isolate revoking: write D1 directly so this isolate's
    // 5 s grant cache still says "active".
    env.DB.sql('UPDATE agent_grants SET revoked_at = ? WHERE grant_id = ?', Math.floor(Date.now() / 1000), g.grantId);
    const res = await submitRaw(g.grantId, g.secret, await sealMany(g.agentKey, ['b']));
    assert.equal(res.status, 403);
    assert.equal(res.text, '{"error":"forbidden"}');
    assert.equal(env.DB.sql('SELECT COUNT(*) AS n FROM agent_inbox WHERE item_id = ?', 'b')[0].n, 0);
  });
});

// ============ caps ============

describe('agent caps (429 with remaining counts)', () => {
  it('lifetime cap: 10,000 items per grant', async () => {
    const g = await newGrant();
    setGrant(g.grantId, { items_used: 9999 });

    const over = await submitRaw(g.grantId, g.secret, await sealMany(g.agentKey, ['l1', 'l2']));
    assert.equal(over.status, 429);
    assert.equal(over.body.cap, 'lifetime');
    assert.equal(over.body.accepted, 0);
    assert.deepEqual(over.body.remaining, { ...FULL, lifetime: 1 });
    assert.equal(waitingCount(g.grantId), 0);
    assert.equal(grantRow(g.grantId).items_used, 9999, 'failed reservation must not consume the cap');

    const fits = await submitRaw(g.grantId, g.secret, await sealMany(g.agentKey, ['l1']));
    assert.equal(fits.status, 200);
    assert.equal(fits.body.remaining.lifetime, 0);

    const after = await submitRaw(g.grantId, g.secret, await sealMany(g.agentKey, ['l3']));
    assert.equal(after.status, 429);
    assert.equal(after.body.cap, 'lifetime');
  });

  it('daily cap: 3,000 items per UTC day, with Retry-After, resetting on a new day', async () => {
    const g = await newGrant();
    const today = utcDay(Date.now());
    setGrant(g.grantId, { day: today, day_count: 2999 });

    const over = await submitRaw(g.grantId, g.secret, await sealMany(g.agentKey, ['d1', 'd2']));
    assert.equal(over.status, 429);
    assert.equal(over.body.cap, 'daily');
    assert.equal(over.body.remaining.daily, 1);
    const retryAfter = Number(over.headers.get('Retry-After'));
    assert.ok(retryAfter > 0 && retryAfter <= 86400);

    assert.equal((await submitRaw(g.grantId, g.secret, await sealMany(g.agentKey, ['d1']))).status, 200);
    assert.equal((await submitRaw(g.grantId, g.secret, await sealMany(g.agentKey, ['d3']))).body.cap, 'daily');

    // Yesterday's count doesn't apply today.
    setGrant(g.grantId, { day: '2000-01-01', day_count: 3000 });
    const fresh = await submitRaw(g.grantId, g.secret, await sealMany(g.agentKey, ['d4', 'd5']));
    assert.equal(fresh.status, 200);
    assert.equal(fresh.body.remaining.daily, 2998);
    assert.equal(grantRow(g.grantId).day, today);
    assert.equal(grantRow(g.grantId).day_count, 2);
  });

  it('per-grant waiting cap: a single grant is stopped at 1,000 while the account still has room', async () => {
    const g = await newGrant();
    const sibling = await newGrant({ app: 'notes' });
    for (let chunk = 0; chunk < 10; chunk++) {
      const ids = Array.from({ length: 100 }, (_, i) => `w${chunk}-${i}`);
      const r = await submitRaw(g.grantId, g.secret, await sealMany(g.agentKey, ids, () => 'x'));
      assert.equal(r.status, 200, `chunk ${chunk}`);
      assert.equal(r.body.accepted, 100);
    }
    assert.equal(waitingCount(g.grantId), 1000);

    const over = await submitRaw(g.grantId, g.secret, await sealMany(g.agentKey, ['one-more']));
    assert.equal(over.status, 429);
    assert.equal(over.body.cap, 'waiting');
    assert.equal(over.body.accepted, 0);
    assert.deepEqual(over.body.remaining, {
      lifetime: 9000, daily: 2000, waiting: 0, account_waiting: 1000,
    }, 'the account still has 1,000 free slots');
    assert.equal(over.headers.get('Retry-After'), null);
    assert.equal(grantRow(g.grantId).items_used, 1000, 'failed reservation must not consume the cap');
    assert.equal(waitingCount(g.grantId), 1000);

    // The account's room is still usable by its other grants.
    const other = await submitRaw(sibling.grantId, sibling.secret, await sealMany(sibling.agentKey, ['s1']));
    assert.equal(other.status, 200);
    assert.equal(other.body.remaining.account_waiting, 999);
  });

  it('per-grant waiting cap is all-or-nothing; acking frees space', async () => {
    const g = await newGrant();
    seedWaiting(g.grantId, DLK_A, 999);

    const over = await submitRaw(g.grantId, g.secret, await sealMany(g.agentKey, ['w1', 'w2']));
    assert.equal(over.status, 429);
    assert.equal(over.body.cap, 'waiting');
    assert.deepEqual(over.body.remaining, { ...FULL, waiting: 1, account_waiting: 1001 });
    assert.equal(waitingCount(g.grantId), 999, 'nothing from the request is stored');

    assert.equal((await submitRaw(g.grantId, g.secret, await sealMany(g.agentKey, ['w1']))).status, 200);
    assert.equal((await submitRaw(g.grantId, g.secret, await sealMany(g.agentKey, ['w2']))).body.cap, 'waiting');

    const ack = await call('POST', '/api/v1/agent-inbox/ack', {
      jwt: g.jwt, body: { items: [{ grant_id: g.grantId, item_id: 'seed-1' }] },
    });
    assert.equal(ack.body.deleted, 1);
    assert.equal((await submitRaw(g.grantId, g.secret, await sealMany(g.agentKey, ['w2']))).status, 200);
    assert.equal(waitingCount(g.grantId), 1000);
  });

  it('concurrent submits never push a grant past its lifetime cap', async () => {
    const g = await newGrant();
    setGrant(g.grantId, { items_used: 9990 });
    const sealed = await sealMany(g.agentKey, Array.from({ length: 20 }, (_, i) => `c${i}`));
    const results = await Promise.all(sealed.map((it) => submitRaw(g.grantId, g.secret, [it])));
    assert.equal(results.filter((r) => r.status === 200).length, 10);
    assert.equal(results.filter((r) => r.status === 429).length, 10);
    assert.equal(grantRow(g.grantId).items_used, 10000);
    assert.equal(waitingCount(g.grantId), 10);
  });

  it('a grant over its waiting cap does not affect other grants', async () => {
    const g1 = await newGrant();
    const g2 = await newGrant();
    seedWaiting(g1.grantId, DLK_A, 1000);
    assert.equal((await submitRaw(g1.grantId, g1.secret, await sealMany(g1.agentKey, ['z']))).status, 429);
    assert.equal((await submitRaw(g2.grantId, g2.secret, await sealMany(g2.agentKey, ['z']))).status, 200);
  });

  it('account waiting cap: 2,000 across all of an account\'s grants and apps; 429 with remaining; acking frees space', async () => {
    const books = await newGrant();
    const books2 = await newGrant();
    const notes = await newGrant({ app: 'notes' });
    const other = await newGrant({ dlk: DLK_B });
    seedWaiting(books.grantId, DLK_A, 900);
    seedWaiting(books2.grantId, DLK_A, 900);
    seedWaiting(notes.grantId, DLK_A, 199, 'notes');

    const over = await submitRaw(notes.grantId, notes.secret, await sealMany(notes.agentKey, ['n1', 'n2']));
    assert.equal(over.status, 429);
    assert.equal(over.body.cap, 'account_waiting');
    assert.equal(over.body.accepted, 0);
    assert.deepEqual(over.body.remaining, { ...FULL, waiting: 1000 - 199, account_waiting: 1 });
    assert.equal(over.headers.get('Retry-After'), null);
    assert.equal(grantRow(notes.grantId).items_used, 0, 'failed reservation must not consume the cap');
    assert.equal(accountWaiting(DLK_A), 1999);

    // The last slot goes to whichever grant asks first; then every grant on
    // the account is full, while other accounts are unaffected.
    const last = await submitRaw(books.grantId, books.secret, await sealMany(books.agentKey, ['b1']));
    assert.equal(last.status, 200);
    assert.equal(last.body.remaining.account_waiting, 0);
    for (const g of [books, books2, notes]) {
      const r = await submitRaw(g.grantId, g.secret, await sealMany(g.agentKey, ['more']));
      assert.equal(r.status, 429);
      assert.equal(r.body.cap, 'account_waiting');
    }
    assert.equal((await submitRaw(other.grantId, other.secret, await sealMany(other.agentKey, ['o1']))).status, 200);
    assert.equal(accountWaiting(DLK_A), 2000);

    // Resubmitting an item that is already waiting needs no capacity.
    const dup = await submitRaw(books.grantId, books.secret, await sealMany(books.agentKey, ['b1']));
    assert.equal(dup.status, 200);
    assert.deepEqual([dup.body.accepted, dup.body.duplicate], [0, 1]);

    // Acking in one app frees space for a grant in another.
    const ack = await call('POST', '/api/v1/agent-inbox/ack', {
      jwt: books.jwt, body: { items: [{ grant_id: books.grantId, item_id: 'seed-1' }] },
    });
    assert.equal(ack.body.deleted, 1);
    const freed = await submitRaw(notes.grantId, notes.secret, await sealMany(notes.agentKey, ['n1']));
    assert.equal(freed.status, 200);
    assert.equal(freed.body.remaining.account_waiting, 0);
    assert.equal(accountWaiting(DLK_A), 2000);
  });

  it('account waiting cap is checked against the whole request, not per item', async () => {
    const [filler1, filler2, g] = [await newGrant(), await newGrant(), await newGrant()];
    seedWaiting(filler1.grantId, DLK_A, 1000);
    seedWaiting(filler2.grantId, DLK_A, 990);
    const eleven = await sealMany(g.agentKey, Array.from({ length: 11 }, (_, i) => `x${i}`));
    const over = await submitRaw(g.grantId, g.secret, eleven);
    assert.equal(over.status, 429);
    assert.equal(over.body.cap, 'account_waiting');
    assert.equal(over.body.remaining.account_waiting, 10);
    assert.equal(accountWaiting(DLK_A), 1990, 'all-or-nothing: nothing from the request is stored');
    assert.equal((await submitRaw(g.grantId, g.secret, eleven.slice(0, 10))).status, 200);
    assert.equal(accountWaiting(DLK_A), 2000);
  });

  it('concurrent submits across grants and apps never push an account past 2,000 waiting', async () => {
    const [filler1, filler2] = [await newGrant(), await newGrant()];
    seedWaiting(filler1.grantId, DLK_A, 1000);
    seedWaiting(filler2.grantId, DLK_A, 990);
    const grants = [await newGrant(), await newGrant(), await newGrant({ app: 'notes' })];
    const jobs = [];
    for (const [gi, g] of grants.entries()) {
      for (const item of await sealMany(g.agentKey, Array.from({ length: 10 }, (_, i) => `c${gi}-${i}`))) {
        jobs.push(submitRaw(g.grantId, g.secret, [item]));
      }
    }
    const results = await Promise.all(jobs);
    assert.equal(results.filter((r) => r.status === 200).length, 10);
    assert.equal(results.filter((r) => r.status === 429).length, 20);
    assert.ok(results.filter((r) => r.status === 429).every((r) => r.body.cap === 'account_waiting'));
    assert.equal(accountWaiting(DLK_A), 2000);
    const used = grants.reduce((sum, g) => sum + grantRow(g.grantId).items_used, 0);
    assert.equal(used, 10, 'rejected submits consumed no lifetime/daily cap');
  });
});

// ============ duplicates / limits ============

describe('agent submit: duplicates and size/count limits', () => {
  it('reports accepted vs duplicate; duplicates consume no caps', async () => {
    const g = await newGrant();
    const [a, b, c, d] = await sealMany(g.agentKey, ['a', 'b', 'c', 'd']);

    let r = await submitRaw(g.grantId, g.secret, [a, b]);
    assert.deepEqual([r.body.accepted, r.body.duplicate], [2, 0]);

    r = await submitRaw(g.grantId, g.secret, [a, b, c]);
    assert.deepEqual([r.body.accepted, r.body.duplicate], [1, 2]);

    // Same item_id twice in one request: first wins.
    const d2 = await sealAgentItem(g.agentKey, 'd', 'second copy');
    r = await submitRaw(g.grantId, g.secret, [d, d2]);
    assert.deepEqual([r.body.accepted, r.body.duplicate], [1, 1]);

    // Fully-duplicate request: 200, nothing consumed.
    r = await submitRaw(g.grantId, g.secret, [a, b, c, d]);
    assert.equal(r.status, 200);
    assert.deepEqual([r.body.accepted, r.body.duplicate], [0, 4]);
    assert.deepEqual(r.body.remaining, { lifetime: 9996, daily: 2996, waiting: 996, account_waiting: 1996 });

    const row = grantRow(g.grantId);
    assert.equal(row.items_used, 4);
    assert.equal(row.day_count, 4);
    const stored = env.DB.sql('SELECT ct FROM agent_inbox WHERE item_id = ?', 'd')[0];
    assert.equal(bytesToBase64Url(stored.ct), d.ct, 'first copy of a duplicated item_id is kept');
  });

  it('a fully-duplicate retry after revoke is still forbidden', async () => {
    const g = await newGrant();
    const items = await sealMany(g.agentKey, ['a']);
    assert.equal((await submitRaw(g.grantId, g.secret, items)).status, 200);
    env.DB.sql('UPDATE agent_grants SET revoked_at = 1 WHERE grant_id = ?', g.grantId);
    assert.equal((await submitRaw(g.grantId, g.secret, items)).status, 403);
  });

  it('100 items per request; 101 is rejected', async () => {
    const g = await newGrant();
    const ids = Array.from({ length: 101 }, (_, i) => `n${i}`);
    const sealed = await sealMany(g.agentKey, ids, () => 'x');
    const over = await submitRaw(g.grantId, g.secret, sealed);
    assert.equal(over.status, 400);
    assert.equal(waitingCount(g.grantId), 0);
    const ok = await submitRaw(g.grantId, g.secret, sealed.slice(0, 100));
    assert.equal(ok.status, 200);
    assert.equal(ok.body.accepted, 100);
    await assert.rejects(
      submitAgentItems({ apiBase: BASE, agentKey: g.agentKey, items: sealed, fetch: agentFetch() }),
      /0-100/,
    );
  });

  it('8 KiB of ciphertext accepted and stored as 8192 bytes; 8193 rejected with 413', async () => {
    const g = await newGrant();
    const max = await sealAgentItem(g.agentKey, 'max', new Uint8Array(8176).fill(7));
    assert.equal((await submitRaw(g.grantId, g.secret, [max])).status, 200);
    const [row] = env.DB.sql(
      `SELECT typeof(ct) AS t, length(ct) AS ct_len, length(enc) AS enc_len FROM agent_inbox WHERE item_id = 'max'`,
    );
    assert.deepEqual({ ...row }, { t: 'blob', ct_len: 8192, enc_len: 32 });

    // The seal helper refuses oversize plaintext, so hand-craft an oversize ct.
    const over = { item_id: 'over', enc: max.enc, ct: randomB64u(8193) };
    const res = await submitRaw(g.grantId, g.secret, [over]);
    assert.equal(res.status, 413);
    assert.match(res.body.error, /8192/);
    // One oversize item rejects the whole request.
    assert.equal((await submitRaw(g.grantId, g.secret, [{ ...max, item_id: 'ok2' }, over])).status, 413);
    assert.equal(waitingCount(g.grantId), 1);

    // The stored bytes come back intact and open.
    const page = await call('GET', `/api/v1/agent-inbox?grant_id=${g.grantId}`, { jwt: g.jwt });
    assert.equal(page.body.items[0].ct, max.ct);
    const pt = await openAgentItem({
      inboxPrivateKey: g.kp.privateKey, app: APP, grantId: g.grantId, itemId: 'max',
      enc: page.body.items[0].enc, ct: page.body.items[0].ct,
    });
    assert.equal(pt.length, 8176);
  });

  it('rejects malformed items and bodies with 400', async () => {
    const g = await newGrant();
    const [good] = await sealMany(g.agentKey, ['good']);
    const bad = {
      'missing items': undefined,
      'not an array': 'x',
      'bad item_id': [{ ...good, item_id: 'has space' }],
      'long item_id': [{ ...good, item_id: 'x'.repeat(129) }],
      'short enc': [{ ...good, enc: randomB64u(31) }],
      'padded enc': [{ ...good, enc: good.enc + '=' }],
      'ct shorter than tag': [{ ...good, ct: randomB64u(15) }],
      'non-object item': [null],
    };
    for (const [why, items] of Object.entries(bad)) {
      assert.equal((await submitRaw(g.grantId, g.secret, items)).status, 400, why);
    }
    const notJson = await call('POST', `/api/v1/agent-inbox/${g.grantId}/items`, {
      bearer: `Bearer ${g.secret}`, rawBody: '{nope',
    });
    assert.equal(notJson.status, 400);
    assert.equal(waitingCount(g.grantId), 0);
  });
});

// ============ revoke / ack / ownership ============

describe('revoke, ack and ownership', () => {
  it('revoke deletes waiting items and blocks the agent; repeat revoke is idempotent', async () => {
    const g = await newGrant();
    const keep = await newGrant();
    await submitRaw(g.grantId, g.secret, await sealMany(g.agentKey, ['r1', 'r2', 'r3']));
    await submitRaw(keep.grantId, keep.secret, await sealMany(keep.agentKey, ['k1']));

    const rev = await call('DELETE', `/api/v1/agent-grants/${g.grantId}`, { jwt: g.jwt });
    assert.equal(rev.status, 200);
    assert.deepEqual(rev.body, { revoked: true, grant_id: g.grantId, deleted_items: 3, already_revoked: false });
    assert.equal(waitingCount(g.grantId), 0);
    assert.equal(waitingCount(keep.grantId), 1, 'other grants keep their items');

    assert.equal((await submitRaw(g.grantId, g.secret, await sealMany(g.agentKey, ['r4']))).status, 403);

    const again = await call('DELETE', `/api/v1/agent-grants/${g.grantId}`, { jwt: g.jwt });
    assert.equal(again.status, 200);
    assert.equal(again.body.already_revoked, true);
    assert.equal(again.body.deleted_items, 0);

    const list = await call('GET', '/api/v1/agent-grants', { jwt: g.jwt });
    assert.ok(list.body.grants.find((x) => x.grant_id === g.grantId).revoked_at > 0);
  });

  it('ack deletes only the named items and returns the count', async () => {
    const g = await newGrant();
    await submitRaw(g.grantId, g.secret, await sealMany(g.agentKey, ['a1', 'a2', 'a3']));
    const ack = await call('POST', '/api/v1/agent-inbox/ack', {
      jwt: g.jwt,
      body: { items: [
        { grant_id: g.grantId, item_id: 'a1' },
        { grant_id: g.grantId, item_id: 'a3' },
        { grant_id: g.grantId, item_id: 'missing' },
      ] },
    });
    assert.deepEqual(ack.body, { deleted: 2 });
    const page = await call('GET', '/api/v1/agent-inbox', { jwt: g.jwt });
    assert.deepEqual(page.body.items.map((i) => i.item_id), ['a2']);

    for (const items of [[], 'x', [{ grant_id: 'bad', item_id: 'a2' }], [{ grant_id: g.grantId }],
      Array.from({ length: 501 }, () => ({ grant_id: g.grantId, item_id: 'a2' }))]) {
      assert.equal((await call('POST', '/api/v1/agent-inbox/ack', { jwt: g.jwt, body: { items } })).status, 400);
    }
  });

  it('another account cannot list, fetch, ack or revoke your grants or items', async () => {
    const g = await newGrant({ dlk: DLK_A });
    await submitRaw(g.grantId, g.secret, await sealMany(g.agentKey, ['mine']));
    const jwtB = await userJwt(DLK_B);

    assert.deepEqual((await call('GET', '/api/v1/agent-grants', { jwt: jwtB })).body, { grants: [] });
    assert.deepEqual((await call('GET', '/api/v1/agent-inbox', { jwt: jwtB })).body.items, []);
    assert.deepEqual(
      (await call('GET', `/api/v1/agent-inbox?grant_id=${g.grantId}`, { jwt: jwtB })).body.items, [],
    );
    const ack = await call('POST', '/api/v1/agent-inbox/ack', {
      jwt: jwtB, body: { items: [{ grant_id: g.grantId, item_id: 'mine' }] },
    });
    assert.deepEqual(ack.body, { deleted: 0 });
    const rev = await call('DELETE', `/api/v1/agent-grants/${g.grantId}`, { jwt: jwtB });
    assert.equal(rev.status, 404);
    assert.equal(grantRow(g.grantId).revoked_at, null);
    assert.equal(waitingCount(g.grantId), 1);

    // Same account, different app: also isolated.
    const jwtOtherApp = await userJwt(DLK_A, 'otherapp');
    assert.deepEqual((await call('GET', '/api/v1/agent-inbox', { jwt: jwtOtherApp })).body.items, []);
    assert.equal((await call('DELETE', `/api/v1/agent-grants/${g.grantId}`, { jwt: jwtOtherApp })).status, 404);

    // Unknown and malformed ids are indistinguishable from unowned ones.
    assert.equal((await call('DELETE', `/api/v1/agent-grants/${randomB64u(16)}`, { jwt: g.jwt })).status, 404);
    assert.equal((await call('DELETE', '/api/v1/agent-grants/xyz', { jwt: g.jwt })).status, 404);

    for (const [m, p, body] of [
      ['GET', '/api/v1/agent-grants'], ['GET', '/api/v1/agent-inbox'],
      ['POST', '/api/v1/agent-inbox/ack', { items: [{ grant_id: g.grantId, item_id: 'mine' }] }],
      ['DELETE', `/api/v1/agent-grants/${g.grantId}`],
    ]) {
      assert.equal((await call(m, p, { body })).status, 401, `${m} ${p} without JWT`);
    }
  });

  it('dedupe lasts while an item is waiting; an acked item_id can be submitted again', async () => {
    const g = await newGrant();
    const [a] = await sealMany(g.agentKey, ['a']);
    await submitRaw(g.grantId, g.secret, [a]);
    await call('POST', '/api/v1/agent-inbox/ack', { jwt: g.jwt, body: { items: [{ grant_id: g.grantId, item_id: 'a' }] } });
    const r = await submitRaw(g.grantId, g.secret, [a]);
    assert.deepEqual([r.body.accepted, r.body.duplicate], [1, 0]);
  });
});

// ============ logging ============

describe('status check: empty submit', () => {
  it('returns current remaining counts and writes nothing', async () => {
    const g = await newGrant();
    const notes = await newGrant({ app: 'notes' });
    const today = utcDay(Date.now());
    setGrant(g.grantId, { items_used: 40, day: today, day_count: 7, last_used_at: 123 });
    seedWaiting(g.grantId, DLK_A, 5);
    seedWaiting(notes.grantId, DLK_A, 3, 'notes');
    const rowBefore = grantRow(g.grantId);
    const hitsBefore = env.DB.sql('SELECT COUNT(*) AS n FROM write_rate_limits')[0].n;

    const res = await submitRaw(g.grantId, g.secret, []);
    assert.equal(res.status, 200);
    assert.deepEqual(res.body, {
      accepted: 0, duplicate: 0,
      remaining: { lifetime: 9960, daily: 2993, waiting: 995, account_waiting: 1992 },
    });

    assert.deepEqual(grantRow(g.grantId), rowBefore, 'no cap, day or last_used_at change');
    assert.equal(accountWaiting(DLK_A), 8);
    assert.equal(env.DB.sql('SELECT COUNT(*) AS n FROM write_rate_limits')[0].n, hitsBefore);

    // The SDK helper is the same call.
    assert.deepEqual(
      await getAgentKeyStatus({ apiBase: BASE, agentKey: g.agentKey, fetch: agentFetch() }),
      res.body.remaining,
    );
    const viaSubmit = await submitAgentItems({ apiBase: BASE, agentKey: g.agentKey, items: [], fetch: agentFetch() });
    assert.deepEqual(viaSubmit, res.body);
    assert.deepEqual(grantRow(g.grantId), rowBefore);
  });

  it('succeeds with zeros when every cap is exhausted, and counts against none of them', async () => {
    const g = await newGrant();
    const sibling = await newGrant();
    setGrant(g.grantId, { items_used: 10000, day: utcDay(Date.now()), day_count: 3000 });
    seedWaiting(g.grantId, DLK_A, 1000);
    seedWaiting(sibling.grantId, DLK_A, 1000);
    for (let i = 0; i < 5; i++) {
      const res = await submitRaw(g.grantId, g.secret, []);
      assert.equal(res.status, 200);
      assert.deepEqual(res.body.remaining, { lifetime: 0, daily: 0, waiting: 0, account_waiting: 0 });
    }
    assert.equal(grantRow(g.grantId).items_used, 10000);
    assert.equal((await submitRaw(g.grantId, g.secret, await sealMany(g.agentKey, ['x']))).status, 429);
  });

  it('a wrong, unknown, revoked or expired key still gets the uniform 403 and feeds the limiter', async () => {
    const g = await newGrant();
    const revoked = await newGrant();
    const expired = await newGrant();
    await call('DELETE', `/api/v1/agent-grants/${revoked.grantId}`, { jwt: revoked.jwt });
    setGrant(expired.grantId, { expires_at: Math.floor(Date.now() / 1000) - 1 });
    const ip = '203.0.113.40';

    const cases = [
      [g.grantId, randomB64u(32)],
      [randomB64u(16), g.secret],
      [revoked.grantId, revoked.secret],
      [expired.grantId, expired.secret],
    ];
    for (let i = 0; i < 60; i++) {
      const [grantId, secret] = cases[i % cases.length];
      const res = await submitRaw(grantId, secret, [], { ip });
      assert.equal(res.status, 403, `attempt ${i}`);
      assert.equal(res.text, '{"error":"forbidden"}');
    }
    // 60 failed status checks exhaust the IP's limiter like any other 403.
    const limited = await submitRaw(g.grantId, g.secret, [], { ip });
    assert.equal(limited.status, 429);

    for (const key of [revoked.agentKey, expired.agentKey]) {
      await assert.rejects(
        getAgentKeyStatus({ apiBase: BASE, agentKey: key, fetch: agentFetch('203.0.113.41') }),
        (err) => err instanceof AgentSubmitError && err.status === 403,
      );
    }
  });

  it('a revoked key fails the status check inside the grant-cache window', async () => {
    const g = await newGrant();
    assert.equal((await submitRaw(g.grantId, g.secret, [])).status, 200);
    env.DB.sql('UPDATE agent_grants SET revoked_at = ? WHERE grant_id = ?', Math.floor(Date.now() / 1000), g.grantId);
    assert.equal((await submitRaw(g.grantId, g.secret, [])).status, 403);
  });

  it('a malformed bearer on an empty submit is 401', async () => {
    const g = await newGrant();
    for (const bearer of [undefined, 'Bearer short', `Bearer ${g.secret}=`]) {
      const res = await call('POST', `/api/v1/agent-inbox/${g.grantId}/items`, {
        ...(bearer === undefined ? {} : { bearer }), body: { items: [] },
      });
      assert.equal(res.status, 401);
    }
  });
});

describe('agent submit retries', () => {
  it('a retry of the same 25 sealed items after a lost response is all-duplicate and consumes nothing', async () => {
    const g = await newGrant();
    const group = await sealMany(g.agentKey, Array.from({ length: 25 }, (_, i) => `book-${i}`));
    const first = await submitRaw(g.grantId, g.secret, group);
    assert.deepEqual([first.body.accepted, first.body.duplicate], [25, 0]);
    const rowAfterFirst = grantRow(g.grantId);

    const retry = await submitRaw(g.grantId, g.secret, group);
    assert.equal(retry.status, 200);
    assert.deepEqual([retry.body.accepted, retry.body.duplicate], [0, 25]);
    assert.deepEqual(retry.body.remaining, first.body.remaining);
    assert.equal(grantRow(g.grantId).items_used, rowAfterFirst.items_used);
    assert.equal(grantRow(g.grantId).day_count, rowAfterFirst.day_count);
    assert.equal(waitingCount(g.grantId), 25);
  });

  it('a retry that overlaps an earlier request stores and charges only the new items', async () => {
    const g = await newGrant();
    const group = await sealMany(g.agentKey, Array.from({ length: 25 }, (_, i) => `book-${i}`));
    await submitRaw(g.grantId, g.secret, group.slice(0, 10));
    const retry = await submitRaw(g.grantId, g.secret, group);
    assert.deepEqual([retry.body.accepted, retry.body.duplicate], [15, 10]);
    assert.equal(grantRow(g.grantId).items_used, 25);
    assert.equal(waitingCount(g.grantId), 25);
  });

  it('a retry still succeeds once the grant and the account are at their waiting caps', async () => {
    const [filler, g] = [await newGrant(), await newGrant()];
    seedWaiting(filler.grantId, DLK_A, 1000);
    seedWaiting(g.grantId, DLK_A, 975);
    const group = await sealMany(g.agentKey, Array.from({ length: 25 }, (_, i) => `book-${i}`));
    assert.equal((await submitRaw(g.grantId, g.secret, group)).status, 200);
    assert.equal(accountWaiting(DLK_A), 2000);
    assert.equal(waitingCount(g.grantId), 1000);
    const retry = await submitRaw(g.grantId, g.secret, group);
    assert.equal(retry.status, 200);
    assert.deepEqual([retry.body.accepted, retry.body.duplicate], [0, 25]);
  });
});

describe('agent secrets never reach logs', () => {
  it('no console output contains the bearer secret or agent key across success and failure paths', async () => {
    const lines = [];
    const orig = { log: console.log, error: console.error, info: console.info, warn: console.warn };
    for (const k of Object.keys(orig)) {
      console[k] = (...args) => { lines.push(args.map(String).join(' ')); };
    }
    let g;
    try {
      g = await newGrant();
      await submitRaw(g.grantId, g.secret, await sealMany(g.agentKey, ['a']));
      await submitRaw(g.grantId, g.secret.replace(/^./, (c) => (c === 'A' ? 'B' : 'A')), []);
      await submitRaw(g.grantId, g.secret, [{ item_id: 'bad id' }]);
      await call('DELETE', `/api/v1/agent-grants/${g.grantId}`, { jwt: g.jwt });
      await submitRaw(g.grantId, g.secret, await sealMany(g.agentKey, ['b']));
    } finally {
      Object.assign(console, orig);
    }
    for (const line of lines) {
      assert.ok(!line.includes(g.secret), `secret logged: ${line}`);
      assert.ok(!line.includes(g.agentKey.slice(8, 40)), `agent key logged: ${line}`);
    }
  });
});

// ============ batch tombstones ============

describe('POST /api/v1/entries/batch with tombstones', () => {
  function entryTags(dlk, extra) {
    return [
      { name: 'App', value: APP }, { name: 'Type', value: 'books' }, { name: 'Lk', value: dlk }, ...extra,
    ];
  }
  const data = btoa('ciphertext-bytes');

  async function seedAccount(dlk) {
    env.DB.sql(
      `INSERT INTO accounts (credential_lookup_key, public_key, data_lookup_key, wrapped_data_key, rules_json, created_at)
       VALUES (?, 'pk', ?, 'wdk', '[]', 0)`,
      `cred-${dlk}`, dlk,
    );
  }

  function writeHits(dlk) {
    return env.DB.sql('SELECT COALESCE(SUM(count), 0) AS n FROM write_rate_limits WHERE key LIKE ?', `%${dlk}%`)[0].n;
  }

  it('tombstones N entries for one write-rate-limit hit, idempotently', async () => {
    await seedAccount(DLK_A);
    const jwt = await userJwt(DLK_A);
    const created = await call('POST', '/api/v1/entries/batch', {
      jwt, headers: { 'X-Idempotency-Key': 'tombstone-create-key-1' },
      body: { entries: ['e1', 'e2', 'e3'].map((eid) => ({ data, tags: entryTags(DLK_A, [{ name: 'Eid', value: eid }]) })) },
    });
    assert.equal(created.status, 200, created.text);
    const txids = created.body.entries.map((e) => e.txid);
    assert.equal(txids.length, 3);
    const hitsBefore = writeHits(DLK_A);

    const tombBody = {
      entries: txids.map((txid) => ({
        data, tags: entryTags(DLK_A, [{ name: 'Op', value: 'tombstone' }, { name: 'Ref', value: txid }]),
      })),
    };
    const del = await call('POST', '/api/v1/entries/batch', {
      jwt, headers: { 'X-Idempotency-Key': 'tombstone-delete-key-1' }, body: tombBody,
    });
    assert.equal(del.status, 200, del.text);
    assert.equal(del.body.entries.length, 3);
    assert.equal(writeHits(DLK_A) - hitsBefore, 1, 'a 3-item tombstone batch is one write hit');

    const rows = env.DB.sql(
      `SELECT tombstone_ref FROM entries WHERE is_tombstone = 1 AND lookup_key = ? ORDER BY tombstone_ref`, DLK_A,
    );
    assert.deepEqual(rows.map((r) => r.tombstone_ref), [...txids].sort());

    // Same idempotency key → the stored response, no new tombstones.
    const replay = await call('POST', '/api/v1/entries/batch', {
      jwt, headers: { 'X-Idempotency-Key': 'tombstone-delete-key-1' }, body: tombBody,
    });
    assert.deepEqual(replay.body.entries.map((e) => e.txid), del.body.entries.map((e) => e.txid));
    assert.equal(env.DB.sql('SELECT COUNT(*) AS n FROM entries WHERE is_tombstone = 1')[0].n, 3);
  });

  it('rejects a tombstone without Ref (400) or whose Ref is unknown or owned by someone else (404)', async () => {
    await seedAccount(DLK_A);
    await seedAccount(DLK_B);
    const jwtB = await userJwt(DLK_B);
    const created = await call('POST', '/api/v1/entries/batch', {
      jwt: jwtB, headers: { 'X-Idempotency-Key': 'tombstone-b-create-key' },
      body: { entries: [{ data, tags: entryTags(DLK_B, [{ name: 'Eid', value: 'b1' }]) }] },
    });
    const victim = created.body.entries[0].txid;

    const jwtA = await userJwt(DLK_A);
    const tomb = (extra) => call('POST', '/api/v1/entries/batch', {
      jwt: jwtA, headers: { 'X-Idempotency-Key': `tombstone-a-${crypto.randomUUID()}` },
      body: { entries: [{ data, tags: entryTags(DLK_A, [{ name: 'Op', value: 'tombstone' }, ...extra]) }] },
    });
    assert.equal((await tomb([])).status, 400);
    assert.equal((await tomb([{ name: 'Ref', value: 'no-such-txid' }])).status, 404);
    assert.equal((await tomb([{ name: 'Ref', value: victim }])).status, 404);
    assert.equal(env.DB.sql('SELECT COUNT(*) AS n FROM entries WHERE is_tombstone = 1')[0].n, 0);
  });
});
