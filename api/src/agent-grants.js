// agent-grants.js — Agent write access (slim v1, protocol §11).
//
// Data layer + validation for agent grants and the agent inbox. Route
// handlers live in routes/agent-grants.js (user, JWT) and
// routes/agent-inbox.js (agent, bearer secret).

import { timingSafeEqual } from './timing-safe.js';

// ============ CONSTANTS ============

export const MAX_ITEMS_LIFETIME = 10_000;
export const MAX_ITEMS_PER_DAY = 3_000;
// Below the account cap, so one agent can't fill the account's whole inbox.
export const MAX_WAITING_ITEMS_PER_GRANT = 1_000;
// Across all of an account's grants (every app). With 8 KiB items this bounds
// an account's waiting inbox at about 16 MB of D1.
export const MAX_WAITING_ITEMS_PER_ACCOUNT = 2_000;
export const MAX_ACTIVE_GRANTS_PER_ACCOUNT = 10;
export const MAX_ITEMS_PER_BATCH = 100;
// Limit on the stored ciphertext (`ct` bytes, AEAD tag included).
export const MAX_ITEM_CT_BYTES = 8 * 1024;
export const MAX_ACK_ITEMS = 500;
export const DEFAULT_FETCH_LIMIT = 100;
export const MAX_FETCH_LIMIT = 200;
export const MAX_BAD_AUTH_PER_IP_PER_HOUR = 60;

export const GRANT_ID_BYTES = 16;
export const SECRET_BYTES = 32;
export const HPKE_ENC_BYTES = 32;
export const AEAD_TAG_BYTES = 16;
export const MAX_ITEM_PLAINTEXT_BYTES = MAX_ITEM_CT_BYTES - AEAD_TAG_BYTES;
export const MAX_APP_BYTES = 255;

// base64url lengths (no padding) for the fixed-size fields.
const GRANT_ID_B64_LEN = 22;  // 16 bytes
const SECRET_B64_LEN = 43;    // 32 bytes

// Item ids are agent-chosen idempotency keys. Restricted to a URL/JSON-safe
// alphabet so they can be logged by count only and bound into the AAD
// without normalization ambiguity.
const ITEM_ID_RE = /^[A-Za-z0-9_.:-]{1,128}$/;
const B64URL_RE = /^[A-Za-z0-9_-]*$/;

// Upper bound on a submit body: 100 items, each a max-size ciphertext in
// base64url plus enc, item_id and JSON framing.
export const MAX_SUBMIT_BODY_BYTES =
  MAX_ITEMS_PER_BATCH * (Math.ceil((MAX_ITEM_CT_BYTES * 4) / 3) + 256) + 1024;

const GRANT_CACHE_TTL_MS = 5_000;
const GRANT_CACHE_MAX_ENTRIES = 10_000;
const _grantCache = new Map(); // grant_id -> { row|null, cachedAt }

// ============ ENCODING ============

export function base64UrlEncode(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * Strict base64url decode: unpadded alphabet only, and the input must be the
 * canonical encoding of its bytes (rejects non-zero trailing bits), so one
 * byte string has exactly one accepted spelling.
 */
export function base64UrlDecodeStrict(s) {
  if (typeof s !== 'string' || !B64URL_RE.test(s) || s.length % 4 === 1) return null;
  let bytes;
  try {
    const b64 = s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4);
    const bin = atob(b64);
    bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  } catch {
    return null;
  }
  return base64UrlEncode(bytes) === s ? bytes : null;
}

export function isValidGrantId(s) {
  return typeof s === 'string' && s.length === GRANT_ID_B64_LEN
    && base64UrlDecodeStrict(s)?.length === GRANT_ID_BYTES;
}

export function isValidItemId(s) {
  return typeof s === 'string' && ITEM_ID_RE.test(s);
}

/** Decode a bearer secret; null unless it is exactly 32 bytes of canonical base64url. */
export function decodeSecret(s) {
  if (typeof s !== 'string' || s.length !== SECRET_B64_LEN) return null;
  const bytes = base64UrlDecodeStrict(s);
  return bytes && bytes.length === SECRET_BYTES ? bytes : null;
}

// ============ SECRETS ============

function randomBytes(n) {
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return b;
}

export function generateGrantId() {
  return base64UrlEncode(randomBytes(GRANT_ID_BYTES));
}

/** 256-bit bearer secret from crypto.getRandomValues, base64url. */
export function generateSecret() {
  return base64UrlEncode(randomBytes(SECRET_BYTES));
}

async function sha256Hex(bytes) {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  let hex = '';
  for (const b of digest) hex += b.toString(16).padStart(2, '0');
  return hex;
}

/** Storage hash: hex SHA-256 over the 32 raw secret bytes. */
export async function hashSecret(secretB64) {
  const bytes = decodeSecret(secretB64);
  if (!bytes) throw new Error('hashSecret: secret must be 32 bytes of base64url');
  return await sha256Hex(bytes);
}

// Compared against when the grant doesn't exist, so unknown-grant and
// wrong-secret take the same hash + compare path.
const DUMMY_SECRET_HASH = '0'.repeat(64);

/**
 * Constant-time check of decoded secret bytes against the stored hash.
 * `storedHash` may be null (unknown grant); the compare still runs.
 */
export async function verifySecret(secretBytes, storedHash) {
  const computed = await sha256Hex(secretBytes);
  const ok = timingSafeEqual(computed, storedHash || DUMMY_SECRET_HASH);
  return ok && !!storedHash;
}

// ============ TIME ============

export function utcDay(nowMs) {
  return new Date(nowMs).toISOString().slice(0, 10);
}

export function secondsUntilUtcMidnight(nowMs) {
  const d = new Date(nowMs);
  const next = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1);
  return Math.max(1, Math.ceil((next - nowMs) / 1000));
}

// ============ GRANT LOOKUP (agent auth) ============

/**
 * Look up a grant for agent auth, with a 5-second per-isolate cache (same
 * TTL as sessions). The cache only speeds up rejection and the secret
 * check; the submit transaction re-checks revoked_at / expires_at in D1, so
 * a stale "active" cache entry can never let a revoked key write.
 */
export async function lookupGrantForAuth(env, grantId, nowMs) {
  const cached = _grantCache.get(grantId);
  if (cached && nowMs - cached.cachedAt < GRANT_CACHE_TTL_MS) return cached.row;

  const row = await env.DB.prepare(
    'SELECT grant_id, dlk, app, secret_hash, revoked_at, expires_at FROM agent_grants WHERE grant_id = ?1'
  ).bind(grantId).first();

  if (_grantCache.size >= GRANT_CACHE_MAX_ENTRIES) _grantCache.clear();
  _grantCache.set(grantId, { row: row || null, cachedAt: nowMs });
  return row || null;
}

export function isGrantRowActive(row, nowSeconds) {
  return !!row && row.revoked_at == null && (row.expires_at == null || row.expires_at > nowSeconds);
}

export function invalidateGrantCache(grantId) {
  _grantCache.delete(grantId);
}

export function _resetGrantCache() {
  _grantCache.clear();
}

// ============ PER-IP BAD-AUTH LIMITER ============
//
// Every 403 on the agent endpoint (wrong secret, unknown, revoked, expired
// grant) counts against the caller's IP. Once over the cap, the endpoint
// answers 429 before touching D1. KV-backed so the limit holds across
// isolates; fails open on KV errors like the other Tarn limiters.

async function badAuthKey(request, nowMs) {
  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  const digest = new Uint8Array(
    await crypto.subtle.digest('SHA-256', new TextEncoder().encode(ip + '-tarn-agent-auth-salt'))
  );
  let hex = '';
  for (const b of digest.slice(0, 8)) hex += b.toString(16).padStart(2, '0');
  return `agent-bad-auth:${hex}:${new Date(nowMs).toISOString().slice(0, 13)}`;
}

function secondsUntilNextHour(nowMs) {
  return Math.max(1, Math.ceil((3_600_000 - (nowMs % 3_600_000)) / 1000));
}

export async function checkBadAuthLimit(env, request, nowMs) {
  if (!env.RATE_KV) return { allowed: true };
  try {
    const raw = await env.RATE_KV.get(await badAuthKey(request, nowMs));
    const count = parseInt(raw || '0', 10) || 0;
    if (count >= MAX_BAD_AUTH_PER_IP_PER_HOUR) {
      return { allowed: false, retryAfter: secondsUntilNextHour(nowMs) };
    }
  } catch (err) {
    console.warn(`[agent-inbox] bad-auth limiter read failed: ${err?.message || err}`);
  }
  return { allowed: true };
}

export async function recordBadAuth(env, request, nowMs) {
  if (!env.RATE_KV) return;
  try {
    const key = await badAuthKey(request, nowMs);
    const count = parseInt((await env.RATE_KV.get(key)) || '0', 10) || 0;
    await env.RATE_KV.put(key, String(count + 1), { expirationTtl: 3600 });
  } catch (err) {
    console.warn(`[agent-inbox] bad-auth limiter write failed: ${err?.message || err}`);
  }
}

// ============ SUBMIT VALIDATION ============

/**
 * Validate a submit body's `items`. Returns { items } with canonical
 * in-batch dedup applied (first occurrence wins) and `enc`/`ct` decoded to
 * bytes, or { error, status }. An empty array is valid: it is the status
 * check (§11.3).
 */
export function validateSubmitItems(items) {
  if (!Array.isArray(items)) {
    return { error: 'items must be an array', status: 400 };
  }
  if (items.length > MAX_ITEMS_PER_BATCH) {
    return { error: `items: max ${MAX_ITEMS_PER_BATCH} per request`, status: 400 };
  }
  const seen = new Set();
  const unique = [];
  for (let i = 0; i < items.length; i++) {
    const it = items[i];
    if (!it || typeof it !== 'object') return { error: `items[${i}] must be an object`, status: 400 };
    if (!isValidItemId(it.item_id)) {
      return { error: `items[${i}].item_id must match ${ITEM_ID_RE}`, status: 400 };
    }
    const enc = base64UrlDecodeStrict(it.enc);
    if (!enc || enc.length !== HPKE_ENC_BYTES) {
      return { error: `items[${i}].enc must be ${HPKE_ENC_BYTES} bytes of base64url`, status: 400 };
    }
    const ct = base64UrlDecodeStrict(it.ct);
    if (!ct || ct.length < AEAD_TAG_BYTES) {
      return { error: `items[${i}].ct must be base64url ciphertext`, status: 400 };
    }
    if (ct.length > MAX_ITEM_CT_BYTES) {
      return {
        error: `items[${i}].ct exceeds ${MAX_ITEM_CT_BYTES} bytes`,
        status: 413,
      };
    }
    if (seen.has(it.item_id)) continue;
    seen.add(it.item_id);
    unique.push({ item_id: it.item_id, enc, ct });
  }
  return { items: unique };
}

// ============ SUBMIT (atomic caps) ============

async function readGrantUsage(env, grantId) {
  return await env.DB.prepare(
    `SELECT g.revoked_at, g.expires_at, g.items_used, g.day, g.day_count,
            (SELECT COUNT(*) FROM agent_inbox WHERE grant_id = g.grant_id) AS waiting,
            (SELECT COUNT(*) FROM agent_inbox WHERE dlk = g.dlk) AS account_waiting
       FROM agent_grants g WHERE g.grant_id = ?1`
  ).bind(grantId).first();
}

/**
 * Remaining capacity: `lifetime`, `daily` and `waiting` are this grant's;
 * `account_waiting` is shared by all of the account's grants.
 */
export function remainingFromUsage(usage, today) {
  const dayCount = usage.day === today ? usage.day_count : 0;
  return {
    lifetime: Math.max(0, MAX_ITEMS_LIFETIME - usage.items_used),
    daily: Math.max(0, MAX_ITEMS_PER_DAY - dayCount),
    waiting: Math.max(0, MAX_WAITING_ITEMS_PER_GRANT - usage.waiting),
    account_waiting: Math.max(0, MAX_WAITING_ITEMS_PER_ACCOUNT - usage.account_waiting),
  };
}

/**
 * Insert sealed items for an authenticated grant, enforcing every cap
 * atomically.
 *
 * One D1 batch (a single transaction): a conditional UPDATE reserves
 * `n = new items` against the lifetime, daily, per-grant waiting and
 * per-account waiting caps and re-checks revocation/expiry, stamping a fresh
 * reserve_token; each INSERT is gated on
 * that token, so if the reservation matched no row nothing is inserted.
 * Items already present (idempotent retries) are excluded before reserving;
 * if a concurrent request lands the same item_id first, the INSERT is
 * ignored and the over-reservation is released afterwards, so the race can
 * only under-use a cap, never exceed it.
 *
 * An empty `items` (the status check) writes nothing and consumes no caps,
 * but still fails for an inactive grant.
 *
 * @returns {{ status: 'ok', accepted, duplicate, remaining }
 *         | { status: 'inactive' }
 *         | { status: 'cap', cap, remaining }}
 */
export async function submitItems(env, grantId, items, nowMs) {
  const nowSeconds = Math.floor(nowMs / 1000);
  const today = utcDay(nowMs);

  let fresh = items;
  if (items.length > 0) {
    const existing = await env.DB.prepare(
      'SELECT item_id FROM agent_inbox WHERE grant_id = ?1 AND item_id IN (SELECT value FROM json_each(?2))'
    ).bind(grantId, JSON.stringify(items.map(i => i.item_id))).all();
    const existingIds = new Set((existing.results || []).map(r => r.item_id));
    fresh = items.filter(i => !existingIds.has(i.item_id));
  }
  const n = fresh.length;

  if (n > 0) {
    const token = crypto.randomUUID();
    const reserve = env.DB.prepare(
      `UPDATE agent_grants SET
         items_used = items_used + ?2,
         day_count = CASE WHEN day = ?3 THEN day_count + ?2 ELSE ?2 END,
         day = ?3,
         last_used_at = ?4,
         reserve_token = ?5
       WHERE grant_id = ?1
         AND revoked_at IS NULL
         AND (expires_at IS NULL OR expires_at > ?4)
         AND items_used + ?2 <= ?6
         AND (CASE WHEN day = ?3 THEN day_count ELSE 0 END) + ?2 <= ?7
         AND (SELECT COUNT(*) FROM agent_inbox WHERE grant_id = ?1) + ?2 <= ?8
         AND (SELECT COUNT(*) FROM agent_inbox i WHERE i.dlk = agent_grants.dlk) + ?2 <= ?9`
    ).bind(grantId, n, today, nowSeconds, token,
      MAX_ITEMS_LIFETIME, MAX_ITEMS_PER_DAY, MAX_WAITING_ITEMS_PER_GRANT,
      MAX_WAITING_ITEMS_PER_ACCOUNT);

    const inserts = fresh.map(it => env.DB.prepare(
      `INSERT OR IGNORE INTO agent_inbox (grant_id, dlk, app, item_id, enc, ct, received_at)
       SELECT grant_id, dlk, app, ?2, ?3, ?4, ?5 FROM agent_grants
        WHERE grant_id = ?1 AND reserve_token = ?6`
    ).bind(grantId, it.item_id, it.enc, it.ct, nowSeconds, token));

    const results = await env.DB.batch([reserve, ...inserts]);
    const reserved = (results[0]?.meta?.changes ?? 0) === 1;

    if (!reserved) {
      const usage = await readGrantUsage(env, grantId);
      if (!usage || !isGrantRowActive(usage, nowSeconds)) return { status: 'inactive' };
      const remaining = remainingFromUsage(usage, today);
      const cap = ['lifetime', 'daily', 'waiting', 'account_waiting']
        .find(c => n > remaining[c]) ?? 'account_waiting';
      return { status: 'cap', cap, remaining };
    }

    const inserted = results.slice(1).reduce((s, r) => s + (r?.meta?.changes ?? 0), 0);
    if (inserted < n) {
      await env.DB.prepare(
        `UPDATE agent_grants SET
           items_used = MAX(0, items_used - ?2),
           day_count = CASE WHEN day = ?3 THEN MAX(0, day_count - ?2) ELSE day_count END
         WHERE grant_id = ?1`
      ).bind(grantId, n - inserted, today).run();
    }

    const usage = await readGrantUsage(env, grantId);
    return {
      status: 'ok',
      accepted: inserted,
      duplicate: items.length - inserted,
      remaining: usage ? remainingFromUsage(usage, today) : null,
    };
  }

  const usage = await readGrantUsage(env, grantId);
  if (!usage || !isGrantRowActive(usage, nowSeconds)) return { status: 'inactive' };
  return {
    status: 'ok',
    accepted: 0,
    duplicate: items.length,
    remaining: remainingFromUsage(usage, today),
  };
}

// ============ USER-SIDE OPERATIONS ============

/**
 * Create a grant if the account has fewer than MAX_ACTIVE_GRANTS_PER_ACCOUNT
 * active grants. The count and the INSERT are one statement, so concurrent
 * creates cannot overshoot the cap.
 *
 * @returns {{ created: true, grant_id, secret } | { created: false, active }}
 */
export async function createGrant(env, { dlk, app, expiresAt, nowMs }) {
  const nowSeconds = Math.floor(nowMs / 1000);
  const grantId = generateGrantId();
  const secret = generateSecret();
  const secretHash = await hashSecret(secret);

  const res = await env.DB.prepare(
    `INSERT INTO agent_grants (grant_id, dlk, app, secret_hash, items_used, day, day_count, created_at, expires_at)
     SELECT ?1, ?2, ?3, ?4, 0, ?5, 0, ?6, ?7
      WHERE (SELECT COUNT(*) FROM agent_grants
              WHERE dlk = ?2 AND revoked_at IS NULL
                AND (expires_at IS NULL OR expires_at > ?6)) < ?8`
  ).bind(grantId, dlk, app, secretHash, utcDay(nowMs), nowSeconds, expiresAt,
    MAX_ACTIVE_GRANTS_PER_ACCOUNT).run();

  if ((res.meta?.changes ?? 0) !== 1) {
    const row = await env.DB.prepare(
      `SELECT COUNT(*) AS cnt FROM agent_grants
        WHERE dlk = ?1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?2)`
    ).bind(dlk, nowSeconds).first();
    return { created: false, active: row?.cnt ?? MAX_ACTIVE_GRANTS_PER_ACCOUNT };
  }
  return { created: true, grant_id: grantId, secret, created_at: nowSeconds };
}

/**
 * Revoke a grant owned by (dlk, app) and delete its waiting items, in one
 * transaction. Returns null when the caller doesn't own the grant.
 */
export async function revokeGrant(env, { dlk, app, grantId, nowMs }) {
  const owned = await env.DB.prepare(
    'SELECT revoked_at FROM agent_grants WHERE grant_id = ?1 AND dlk = ?2 AND app = ?3'
  ).bind(grantId, dlk, app).first();
  if (!owned) return null;

  const nowSeconds = Math.floor(nowMs / 1000);
  const [, del] = await env.DB.batch([
    env.DB.prepare(
      `UPDATE agent_grants SET revoked_at = COALESCE(revoked_at, ?4)
        WHERE grant_id = ?1 AND dlk = ?2 AND app = ?3`
    ).bind(grantId, dlk, app, nowSeconds),
    env.DB.prepare(
      'DELETE FROM agent_inbox WHERE grant_id = ?1 AND dlk = ?2 AND app = ?3'
    ).bind(grantId, dlk, app),
  ]);
  invalidateGrantCache(grantId);
  return { deleted_items: del?.meta?.changes ?? 0, already_revoked: owned.revoked_at != null };
}

export async function listGrants(env, { dlk, app, nowMs }) {
  const today = utcDay(nowMs);
  const res = await env.DB.prepare(
    `SELECT g.grant_id, g.created_at, g.expires_at, g.revoked_at, g.last_used_at,
            g.items_used, g.day, g.day_count,
            (SELECT COUNT(*) FROM agent_inbox i WHERE i.grant_id = g.grant_id) AS waiting
       FROM agent_grants g
      WHERE g.dlk = ?1 AND g.app = ?2
      ORDER BY g.created_at ASC`
  ).bind(dlk, app).all();
  return (res.results || []).map(r => ({
    grant_id: r.grant_id,
    created_at: r.created_at,
    expires_at: r.expires_at,
    revoked_at: r.revoked_at,
    last_used_at: r.last_used_at,
    items_used: r.items_used,
    items_today: r.day === today ? r.day_count : 0,
    waiting: r.waiting,
  }));
}

function blobToBase64Url(v) {
  return base64UrlEncode(v instanceof Uint8Array ? v : new Uint8Array(v));
}

export async function fetchInbox(env, { dlk, app, grantId, after, limit }) {
  const params = [dlk, app, after, limit];
  let sql = `SELECT seq, grant_id, item_id, enc, ct, received_at FROM agent_inbox
              WHERE dlk = ?1 AND app = ?2 AND seq > ?3`;
  if (grantId) {
    sql += ' AND grant_id = ?5';
    params.push(grantId);
  }
  sql += ' ORDER BY seq ASC LIMIT ?4';
  const res = await env.DB.prepare(sql).bind(...params).all();
  const items = (res.results || []).map(r => ({
    ...r, enc: blobToBase64Url(r.enc), ct: blobToBase64Url(r.ct),
  }));
  return {
    items,
    next_cursor: items.length === limit ? items[items.length - 1].seq : null,
  };
}

/** Delete acked items, scoped to (dlk, app). Unowned pairs are ignored. */
export async function ackItems(env, { dlk, app, items }) {
  const stmts = items.map(it => env.DB.prepare(
    'DELETE FROM agent_inbox WHERE grant_id = ?1 AND item_id = ?2 AND dlk = ?3 AND app = ?4'
  ).bind(it.grant_id, it.item_id, dlk, app));
  const results = await env.DB.batch(stmts);
  return results.reduce((s, r) => s + (r?.meta?.changes ?? 0), 0);
}
