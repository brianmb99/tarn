// routes/agent-inbox.js — Agent endpoint for submitting inbox items
//
// POST /api/v1/agent-inbox/:grant_id/items
//
// Bearer auth with agent secret. Accepts up to 100 HPKE-sealed items per call.
// Idempotent by item_id. Returns accepted/duplicate/remaining counts.

import { jsonResponse, errorResponse } from '../worker.js';
import {
  isGrantActive,
  verifyGrantSecret,
  checkGrantCaps,
  incrementGrantCounters,
  MAX_ITEMS_PER_BATCH,
  MAX_ITEM_SIZE_BYTES
} from '../agent-grants.js';

// Per-IP rate limiting for bad secrets (10 attempts per minute)
const BAD_SECRET_WINDOW_MS = 60_000;
const MAX_BAD_SECRET_ATTEMPTS = 10;
const _badSecretAttempts = new Map(); // ip -> { count, windowStart }

function checkBadSecretRateLimit(ip) {
  const now = Date.now();
  const record = _badSecretAttempts.get(ip);

  if (!record || now - record.windowStart > BAD_SECRET_WINDOW_MS) {
    _badSecretAttempts.set(ip, { count: 1, windowStart: now });
    return { allowed: true };
  }

  if (record.count >= MAX_BAD_SECRET_ATTEMPTS) {
    return { allowed: false, retryAfter: Math.ceil((BAD_SECRET_WINDOW_MS - (now - record.windowStart)) / 1000) };
  }

  record.count++;
  return { allowed: true };
}

// ============ POST /api/v1/agent-inbox/:grant_id/items ============

export async function handleAgentInboxSubmit(request, env, ctx, grantId, cors) {
  const nowMs = Date.now();
  const nowSeconds = Math.floor(nowMs / 1000);
  const nowDate = new Date(nowSeconds * 1000).toISOString().slice(0, 10); // YYYY-MM-DD

  // Extract bearer token
  const authHeader = request.headers.get('Authorization');
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return errorResponse('Missing or invalid Authorization header', 401, cors);
  }

  const providedSecret = authHeader.slice(7);
  if (!providedSecret) {
    return errorResponse('Missing bearer token', 401, cors);
  }

  // Check if grant exists and is active
  const { active, secretHash } = await isGrantActive(env, grantId, nowMs, nowSeconds);
  
  if (!active || !secretHash) {
    return errorResponse('Grant revoked, expired, or not found', 403, cors);
  }

  // Verify secret with constant-time comparison
  const secretValid = await verifyGrantSecret(providedSecret, secretHash);
  
  if (!secretValid) {
    // Rate limit bad attempts by IP
    const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
    const { allowed, retryAfter } = checkBadSecretRateLimit(ip);
    
    if (!allowed) {
      return jsonResponse(
        { error: 'Too many failed attempts', retry_after: retryAfter },
        429,
        { ...cors, 'Retry-After': String(retryAfter) }
      );
    }

    return errorResponse('Invalid secret', 401, cors);
  }

  // Parse request body
  let body;
  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400, cors);
  }

  if (!Array.isArray(body.items)) {
    return errorResponse('items array required', 400, cors);
  }

  if (body.items.length === 0) {
    return errorResponse('items array cannot be empty', 400, cors);
  }

  if (body.items.length > MAX_ITEMS_PER_BATCH) {
    return errorResponse(`Maximum ${MAX_ITEMS_PER_BATCH} items per batch`, 400, cors);
  }

  // Validate item structure and size
  for (const item of body.items) {
    if (!item.item_id || typeof item.item_id !== 'string') {
      return errorResponse('Each item must have item_id string', 400, cors);
    }
    if (!item.enc || typeof item.enc !== 'string') {
      return errorResponse('Each item must have enc string', 400, cors);
    }
    if (!item.ct || typeof item.ct !== 'string') {
      return errorResponse('Each item must have ct string', 400, cors);
    }

    // Check combined size (base64 overhead: ~4/3 of plaintext)
    const totalSize = item.enc.length + item.ct.length;
    if (totalSize > MAX_ITEM_SIZE_BYTES * 2) { // Allow for base64 overhead
      return errorResponse(`Item ${item.item_id} exceeds size limit`, 400, cors);
    }
  }

  // Get grant dlk
  const grant = await env.DB.prepare(
    'SELECT dlk FROM agent_grants WHERE grant_id = ?1'
  ).bind(grantId).first();

  if (!grant) {
    return errorResponse('Grant not found', 404, cors);
  }

  const dlk = grant.dlk;

  // Check caps before accepting
  const capsCheck = await checkGrantCaps(env, grantId, dlk, body.items.length, nowDate);
  
  if (!capsCheck.allowed) {
    return jsonResponse({
      error: capsCheck.reason,
      accepted: 0,
      remaining: capsCheck.remaining || { lifetime: 0, daily: 0 }
    }, 429, cors);
  }

  // Insert items (idempotent by grant_id + item_id)
  let accepted = 0;
  let duplicates = 0;

  for (const item of body.items) {
    try {
      await env.DB.prepare(
        `INSERT INTO agent_inbox (grant_id, dlk, item_id, enc, ct, received_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)`
      ).bind(grantId, dlk, item.item_id, item.enc, item.ct, nowSeconds).run();
      accepted++;
    } catch (err) {
      // Duplicate key (PRIMARY KEY violation) is expected for idempotency
      if (err.message?.includes('UNIQUE constraint failed') || err.message?.includes('PRIMARY KEY')) {
        duplicates++;
      } else {
        console.error('[agent-inbox] Insert failed:', err.message);
        // Continue with other items
      }
    }
  }

  // Update counters only for newly accepted items
  if (accepted > 0) {
    await incrementGrantCounters(env, grantId, accepted, nowDate, nowSeconds);
  }

  return jsonResponse({
    accepted,
    duplicates,
    remaining: capsCheck.remaining
  }, 200, cors);
}
