// agent-grants.js — Agent write access helpers (slim v1)
//
// Agent key = grant_id + bearer secret + inbox public key. The server stores
// only a hash of the secret and enforces caps, revocation, and rate limits.
// Items are HPKE-sealed to the inbox public key (client-side) with
// grant_id|item_id bound in AAD, so the server can't move or read them.

import { timingSafeEqual } from './timing-safe.js';

// ============ CONSTANTS ============

export const MAX_ITEMS_LIFETIME = 10_000;
export const MAX_ITEMS_PER_DAY = 3_000;
export const MAX_WAITING_ITEMS_PER_GRANT = 5_000;
export const MAX_ACTIVE_GRANTS_PER_ACCOUNT = 10;
export const MAX_ITEMS_PER_BATCH = 100;
export const MAX_ITEM_SIZE_BYTES = 16 * 1024; // 16 KiB

const GRANT_CACHE_TTL_MS = 5_000; // Same as session cache
const _grantCache = new Map(); // grant_id -> { active: boolean, cachedAt: number, secretHash?: string }

// ============ GRANT VALIDATION ============

/**
 * Check if a grant is active (not revoked, not expired).
 * Uses per-isolate cache with 5-second TTL to minimize D1 load.
 */
export async function isGrantActive(env, grantId, nowMs, nowSeconds) {
  const cached = _grantCache.get(grantId);
  if (cached && cached.cachedAt > nowMs - GRANT_CACHE_TTL_MS) {
    return { active: cached.active, secretHash: cached.secretHash };
  }

  const row = await env.DB.prepare(
    'SELECT secret_hash, revoked_at, expires_at FROM agent_grants WHERE grant_id = ?1'
  ).bind(grantId).first();

  if (!row) {
    _grantCache.set(grantId, { active: false, cachedAt: nowMs });
    return { active: false, secretHash: null };
  }

  const revoked = row.revoked_at != null;
  const expired = row.expires_at != null && row.expires_at <= nowSeconds;
  const active = !revoked && !expired;

  _grantCache.set(grantId, {
    active,
    cachedAt: nowMs,
    secretHash: active ? row.secret_hash : null
  });

  return { active, secretHash: active ? row.secret_hash : null };
}

/**
 * Invalidate a grant in the local cache (called on revoke).
 */
export function invalidateGrantCache(grantId) {
  _grantCache.set(grantId, { active: false, cachedAt: Date.now() });
}

/**
 * Verify bearer secret against stored hash using constant-time compare.
 */
export async function verifyGrantSecret(providedSecret, storedHash) {
  if (!providedSecret || !storedHash) return false;
  
  // Hash the provided secret
  const encoder = new TextEncoder();
  const data = encoder.encode(providedSecret);
  const hashBuffer = await crypto.subtle.digest('SHA-256', data);
  const hashArray = new Uint8Array(hashBuffer);
  const computedHash = Array.from(hashArray)
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');

  return timingSafeEqual(computedHash, storedHash);
}

/**
 * Generate a cryptographically random secret (32 bytes, base64url).
 */
export function generateSecret() {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return base64urlEncode(bytes);
}

/**
 * Hash a secret for storage (SHA-256, hex).
 */
export async function hashSecret(secret) {
  const encoder = new TextEncoder();
  const data = encoder.encode(secret);
  const hashBuffer = await crypto.subtle.digest('SHA-256', data);
  const hashArray = new Uint8Array(hashBuffer);
  return Array.from(hashArray)
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Check grant caps: lifetime items, daily items, waiting items.
 * Returns { allowed: boolean, reason?: string, remaining?: object }
 */
export async function checkGrantCaps(env, grantId, dlk, itemCount, nowDate) {
  const grant = await env.DB.prepare(
    'SELECT items_used, day_count, day FROM agent_grants WHERE grant_id = ?1'
  ).bind(grantId).first();

  if (!grant) {
    return { allowed: false, reason: 'grant not found' };
  }

  // Check lifetime cap
  if (grant.items_used + itemCount > MAX_ITEMS_LIFETIME) {
    return {
      allowed: false,
      reason: 'lifetime cap exceeded',
      remaining: {
        lifetime: Math.max(0, MAX_ITEMS_LIFETIME - grant.items_used),
        daily: 0
      }
    };
  }

  // Check daily cap (reset if day changed)
  const dayCount = (grant.day === nowDate) ? grant.day_count : 0;
  if (dayCount + itemCount > MAX_ITEMS_PER_DAY) {
    return {
      allowed: false,
      reason: 'daily cap exceeded',
      remaining: {
        lifetime: MAX_ITEMS_LIFETIME - grant.items_used,
        daily: Math.max(0, MAX_ITEMS_PER_DAY - dayCount)
      }
    };
  }

  // Check waiting items cap
  const waitingCount = await env.DB.prepare(
    'SELECT COUNT(*) as cnt FROM agent_inbox WHERE grant_id = ?1'
  ).bind(grantId).first();

  if ((waitingCount?.cnt || 0) + itemCount > MAX_WAITING_ITEMS_PER_GRANT) {
    return {
      allowed: false,
      reason: 'waiting items cap exceeded',
      remaining: {
        lifetime: MAX_ITEMS_LIFETIME - grant.items_used,
        daily: Math.max(0, MAX_ITEMS_PER_DAY - dayCount)
      }
    };
  }

  return {
    allowed: true,
    remaining: {
      lifetime: MAX_ITEMS_LIFETIME - grant.items_used - itemCount,
      daily: MAX_ITEMS_PER_DAY - dayCount - itemCount
    }
  };
}

/**
 * Update grant counters after accepting items.
 */
export async function incrementGrantCounters(env, grantId, itemCount, nowDate, nowSeconds) {
  const grant = await env.DB.prepare(
    'SELECT day_count, day FROM agent_grants WHERE grant_id = ?1'
  ).bind(grantId).first();

  if (!grant) return;

  const dayCount = (grant.day === nowDate) ? grant.day_count : 0;

  await env.DB.prepare(
    'UPDATE agent_grants SET items_used = items_used + ?1, day_count = ?2, day = ?3, last_used_at = ?4 WHERE grant_id = ?5'
  ).bind(itemCount, dayCount + itemCount, nowDate, nowSeconds, grantId).run();
}

/**
 * Count active grants for an account.
 */
export async function countActiveGrants(env, dlk) {
  const result = await env.DB.prepare(
    'SELECT COUNT(*) as cnt FROM agent_grants WHERE dlk = ?1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?2)'
  ).bind(dlk, Math.floor(Date.now() / 1000)).first();
  return result?.cnt || 0;
}

// ============ ENCODING HELPERS ============

function base64urlEncode(bytes) {
  const base64 = btoa(String.fromCharCode(...bytes));
  return base64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}

export function _resetGrantCache() {
  _grantCache.clear();
}
