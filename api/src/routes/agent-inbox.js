// routes/agent-inbox.js — Agent submit endpoint (protocol §11.2).
//
// POST /api/v1/agent-inbox/:grant_id/items
//   Authorization: Bearer <secret>
//
// Status codes:
//   401  missing or malformed bearer secret
//   403  wrong secret, unknown, revoked, or expired grant — one uniform body,
//        so a caller cannot tell these apart; every 403 feeds the per-IP
//        bad-auth limiter
//   429  per-IP bad-auth limit hit, or a grant cap hit (body carries `cap`
//        and `remaining`)
//   400 / 413  malformed body / item over the plaintext size limit

import { jsonResponse, errorResponse } from '../worker.js';
import {
  decodeSecret,
  isValidGrantId,
  lookupGrantForAuth,
  isGrantRowActive,
  verifySecret,
  checkBadAuthLimit,
  recordBadAuth,
  validateSubmitItems,
  submitItems,
  secondsUntilUtcMidnight,
  MAX_SUBMIT_BODY_BYTES,
} from '../agent-grants.js';

async function forbidden(env, request, nowMs, cors) {
  await recordBadAuth(env, request, nowMs);
  return errorResponse('forbidden', 403, cors);
}

export async function handleAgentInboxSubmit(request, env, ctx, grantId, cors) {
  const nowMs = Date.now();
  const nowSeconds = Math.floor(nowMs / 1000);

  const authHeader = request.headers.get('Authorization') || '';
  const secretBytes = authHeader.startsWith('Bearer ') ? decodeSecret(authHeader.slice(7)) : null;
  if (!secretBytes) {
    return errorResponse('Missing or malformed bearer secret', 401, cors);
  }

  const limit = await checkBadAuthLimit(env, request, nowMs);
  if (!limit.allowed) {
    return jsonResponse(
      { error: 'Too many failed agent auth attempts', retry_after: limit.retryAfter },
      429,
      { ...cors, 'Retry-After': String(limit.retryAfter) },
    );
  }

  const row = isValidGrantId(grantId) ? await lookupGrantForAuth(env, grantId, nowMs) : null;
  const secretOk = await verifySecret(secretBytes, row?.secret_hash ?? null);
  if (!secretOk || !isGrantRowActive(row, nowSeconds)) {
    return await forbidden(env, request, nowMs, cors);
  }

  const declared = parseInt(request.headers.get('Content-Length') || '0', 10);
  if (declared > MAX_SUBMIT_BODY_BYTES) {
    return errorResponse('Request body too large', 413, cors);
  }
  const text = await request.text();
  if (text.length > MAX_SUBMIT_BODY_BYTES) {
    return errorResponse('Request body too large', 413, cors);
  }
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    return errorResponse('Invalid JSON', 400, cors);
  }

  const v = validateSubmitItems(body?.items);
  if (v.error) return errorResponse(v.error, v.status, cors);

  const result = await submitItems(env, grantId, v.items, nowMs);

  if (result.status === 'inactive') {
    return await forbidden(env, request, nowMs, cors);
  }
  if (result.status === 'cap') {
    const headers = { ...cors };
    if (result.cap === 'daily') headers['Retry-After'] = String(secondsUntilUtcMidnight(nowMs));
    return jsonResponse({
      error: 'Agent grant cap exceeded',
      cap: result.cap,
      accepted: 0,
      remaining: result.remaining,
    }, 429, headers);
  }

  // `duplicate` also covers repeats of an item_id within this request.
  return jsonResponse({
    accepted: result.accepted,
    duplicate: body.items.length - result.accepted,
    remaining: result.remaining,
  }, 200, cors);
}
