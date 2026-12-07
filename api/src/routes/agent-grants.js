// routes/agent-grants.js — User endpoints for agent write access (protocol §11).
//
// POST   /api/v1/agent-grants          Create a grant (returns the secret once)
// GET    /api/v1/agent-grants          List this account's grants for this app
// DELETE /api/v1/agent-grants/:id      Revoke a grant and delete its waiting items
// GET    /api/v1/agent-inbox           Fetch waiting items (paginated by seq)
// POST   /api/v1/agent-inbox/ack       Delete processed items
//
// Every endpoint requires a user-role JWT with an app claim and is scoped
// to the JWT's (data_lookup_key, app): a caller can only see, revoke, or
// ack grants and items it owns. Unowned grant ids answer 404 (revoke) or
// are silently skipped (ack); they never reveal another account's state.

import { jsonResponse, errorResponse } from '../worker.js';
import { requireAuth } from '../middleware/auth.js';
import {
  createGrant,
  revokeGrant,
  listGrants,
  fetchInbox,
  ackItems,
  isValidGrantId,
  isValidItemId,
  MAX_ACTIVE_GRANTS_PER_ACCOUNT,
  MAX_ITEMS_LIFETIME,
  MAX_ITEMS_PER_DAY,
  MAX_WAITING_ITEMS_PER_GRANT,
  MAX_ITEMS_PER_BATCH,
  MAX_ITEM_CT_BYTES,
  MAX_WAITING_ITEMS_PER_ACCOUNT,
  MAX_ACK_ITEMS,
  MAX_APP_BYTES,
  DEFAULT_FETCH_LIMIT,
  MAX_FETCH_LIMIT,
} from '../agent-grants.js';

const MAX_EXPIRY_SECONDS = 10 * 365 * 24 * 3600;

async function requireUserApp(request, env, ctx) {
  const auth = await requireAuth(request, env, ctx);
  if (!auth || auth.role !== 'user' || !auth.app) return null;
  return auth;
}

async function readJsonBody(request) {
  const text = await request.text();
  if (!text) return { body: {} };
  try {
    return { body: JSON.parse(text) };
  } catch {
    return { error: 'Invalid JSON' };
  }
}

// ============ POST /api/v1/agent-grants ============

export async function handleCreateAgentGrant(request, env, ctx, cors) {
  const auth = await requireUserApp(request, env, ctx);
  if (!auth) return errorResponse('Unauthorized', 401, cors);

  if (new TextEncoder().encode(auth.app).length > MAX_APP_BYTES) {
    return errorResponse('App id too long for agent grants', 400, cors);
  }

  const { body, error } = await readJsonBody(request);
  if (error || !body || typeof body !== 'object' || Array.isArray(body)) {
    return errorResponse('Invalid JSON', 400, cors);
  }

  const nowMs = Date.now();
  const nowSeconds = Math.floor(nowMs / 1000);
  let expiresAt = null;
  if (body.expires_at != null) {
    if (!Number.isInteger(body.expires_at) || body.expires_at <= nowSeconds
        || body.expires_at > nowSeconds + MAX_EXPIRY_SECONDS) {
      return errorResponse('expires_at must be a future unix timestamp (seconds) within 10 years', 400, cors);
    }
    expiresAt = body.expires_at;
  }

  const result = await createGrant(env, {
    dlk: auth.data_lookup_key,
    app: auth.app,
    expiresAt,
    nowMs,
  });
  if (!result.created) {
    return jsonResponse({
      error: `Maximum ${MAX_ACTIVE_GRANTS_PER_ACCOUNT} active agent grants per account`,
      active: result.active,
      max: MAX_ACTIVE_GRANTS_PER_ACCOUNT,
    }, 429, cors);
  }

  return jsonResponse({
    grant_id: result.grant_id,
    secret: result.secret,
    app: auth.app,
    created_at: result.created_at,
    expires_at: expiresAt,
    caps: {
      lifetime_items: MAX_ITEMS_LIFETIME,
      daily_items: MAX_ITEMS_PER_DAY,
      waiting_items: MAX_WAITING_ITEMS_PER_GRANT,
      account_waiting_items: MAX_WAITING_ITEMS_PER_ACCOUNT,
      items_per_request: MAX_ITEMS_PER_BATCH,
      item_ciphertext_bytes: MAX_ITEM_CT_BYTES,
    },
  }, 201, cors);
}

// ============ GET /api/v1/agent-grants ============

export async function handleListAgentGrants(request, env, ctx, cors) {
  const auth = await requireUserApp(request, env, ctx);
  if (!auth) return errorResponse('Unauthorized', 401, cors);
  const grants = await listGrants(env, {
    dlk: auth.data_lookup_key, app: auth.app, nowMs: Date.now(),
  });
  return jsonResponse({ grants }, 200, cors);
}

// ============ DELETE /api/v1/agent-grants/:id ============

export async function handleRevokeAgentGrant(request, env, ctx, grantId, cors) {
  const auth = await requireUserApp(request, env, ctx);
  if (!auth) return errorResponse('Unauthorized', 401, cors);
  if (!isValidGrantId(grantId)) return errorResponse('Grant not found', 404, cors);

  const result = await revokeGrant(env, {
    dlk: auth.data_lookup_key, app: auth.app, grantId, nowMs: Date.now(),
  });
  if (!result) return errorResponse('Grant not found', 404, cors);
  return jsonResponse({
    revoked: true,
    grant_id: grantId,
    deleted_items: result.deleted_items,
    already_revoked: result.already_revoked,
  }, 200, cors);
}

// ============ GET /api/v1/agent-inbox ============

export async function handleFetchAgentInbox(request, env, ctx, cors) {
  const auth = await requireUserApp(request, env, ctx);
  if (!auth) return errorResponse('Unauthorized', 401, cors);

  const url = new URL(request.url);
  const grantId = url.searchParams.get('grant_id');
  if (grantId != null && !isValidGrantId(grantId)) {
    return errorResponse('Invalid grant_id', 400, cors);
  }
  const afterRaw = url.searchParams.get('after');
  const after = afterRaw == null ? 0 : Number(afterRaw);
  if (!Number.isSafeInteger(after) || after < 0) {
    return errorResponse('after must be a non-negative integer cursor', 400, cors);
  }
  const limitRaw = url.searchParams.get('limit');
  const limit = limitRaw == null ? DEFAULT_FETCH_LIMIT : Number(limitRaw);
  if (!Number.isInteger(limit) || limit < 1 || limit > MAX_FETCH_LIMIT) {
    return errorResponse(`limit must be 1-${MAX_FETCH_LIMIT}`, 400, cors);
  }

  const page = await fetchInbox(env, {
    dlk: auth.data_lookup_key, app: auth.app, grantId, after, limit,
  });
  return jsonResponse({ items: page.items, next_cursor: page.next_cursor }, 200, cors);
}

// ============ POST /api/v1/agent-inbox/ack ============

export async function handleAckAgentInbox(request, env, ctx, cors) {
  const auth = await requireUserApp(request, env, ctx);
  if (!auth) return errorResponse('Unauthorized', 401, cors);

  const { body, error } = await readJsonBody(request);
  if (error) return errorResponse('Invalid JSON', 400, cors);
  const items = body?.items;
  if (!Array.isArray(items) || items.length === 0 || items.length > MAX_ACK_ITEMS) {
    return errorResponse(`items must be an array of 1-${MAX_ACK_ITEMS} { grant_id, item_id }`, 400, cors);
  }
  for (let i = 0; i < items.length; i++) {
    if (!isValidGrantId(items[i]?.grant_id) || !isValidItemId(items[i]?.item_id)) {
      return errorResponse(`items[${i}] must be { grant_id, item_id }`, 400, cors);
    }
  }

  const deleted = await ackItems(env, {
    dlk: auth.data_lookup_key, app: auth.app, items,
  });
  return jsonResponse({ deleted }, 200, cors);
}
