// routes/agent-grants.js — User endpoints for agent grant management
//
// POST   /api/v1/agent-grants          Create a new agent grant
// DELETE /api/v1/agent-grants/:id      Revoke a grant
// GET    /api/v1/agent-inbox            Fetch pending inbox items
// POST   /api/v1/agent-inbox/ack        Acknowledge (delete) inbox items

import { jsonResponse, errorResponse } from '../worker.js';
import { requireAuth } from '../middleware/auth.js';
import {
  generateSecret,
  hashSecret,
  countActiveGrants,
  invalidateGrantCache,
  MAX_ACTIVE_GRANTS_PER_ACCOUNT,
  MAX_ITEMS_LIFETIME,
  MAX_ITEMS_PER_DAY,
  MAX_WAITING_ITEMS_PER_GRANT
} from '../agent-grants.js';

// ============ POST /api/v1/agent-grants — Create ============

export async function handleCreateAgentGrant(request, env, ctx, cors) {
  const auth = await requireAuth(request, env, ctx);
  if (!auth || auth.role !== 'user') {
    return errorResponse('Unauthorized', 401, cors);
  }

  // Check active grant limit
  const activeCount = await countActiveGrants(env, auth.data_lookup_key);
  if (activeCount >= MAX_ACTIVE_GRANTS_PER_ACCOUNT) {
    return errorResponse(
      `Maximum ${MAX_ACTIVE_GRANTS_PER_ACCOUNT} active grants per account`,
      429,
      cors
    );
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400, cors);
  }

  // Server generates grant_id and secret for security
  // (prevents client from choosing weak secrets or predictable IDs)
  const grantId = crypto.randomUUID();
  const secret = generateSecret();
  const secretHash = await hashSecret(secret);

  const app = body.app || auth.app || '';
  const expiresAt = body.expires_at || null; // Optional expiry timestamp

  const nowSeconds = Math.floor(Date.now() / 1000);
  const nowDate = new Date(nowSeconds * 1000).toISOString().slice(0, 10); // YYYY-MM-DD

  try {
    await env.DB.prepare(
      `INSERT INTO agent_grants (grant_id, dlk, app, secret_hash, items_used, day_count, day, created_at, last_used_at, expires_at)
       VALUES (?1, ?2, ?3, ?4, 0, 0, ?5, ?6, NULL, ?7)`
    ).bind(grantId, auth.data_lookup_key, app, secretHash, nowDate, nowSeconds, expiresAt).run();
  } catch (err) {
    console.error('[agent-grants] Failed to create grant:', err.message);
    return errorResponse('Failed to create grant', 500, cors);
  }

  // Return grant details to user (secret shown only once)
  return jsonResponse({
    grant_id: grantId,
    secret, // Only time this is ever returned
    app,
    created_at: nowSeconds,
    expires_at: expiresAt,
    caps: {
      lifetime_items: MAX_ITEMS_LIFETIME,
      daily_items: MAX_ITEMS_PER_DAY,
      waiting_items: MAX_WAITING_ITEMS_PER_GRANT
    }
  }, 201, cors);
}

// ============ DELETE /api/v1/agent-grants/:id — Revoke ============

export async function handleRevokeAgentGrant(request, env, ctx, grantId, cors) {
  const auth = await requireAuth(request, env, ctx);
  if (!auth || auth.role !== 'user') {
    return errorResponse('Unauthorized', 401, cors);
  }

  // Verify ownership
  const grant = await env.DB.prepare(
    'SELECT grant_id FROM agent_grants WHERE grant_id = ?1 AND dlk = ?2'
  ).bind(grantId, auth.data_lookup_key).first();

  if (!grant) {
    return errorResponse('Grant not found', 404, cors);
  }

  const nowSeconds = Math.floor(Date.now() / 1000);

  // Mark as revoked
  await env.DB.prepare(
    'UPDATE agent_grants SET revoked_at = ?1 WHERE grant_id = ?2'
  ).bind(nowSeconds, grantId).run();

  // Invalidate cache on this isolate
  invalidateGrantCache(grantId);

  // Delete waiting items for this grant
  await env.DB.prepare(
    'DELETE FROM agent_inbox WHERE grant_id = ?1'
  ).bind(grantId).run();

  return jsonResponse({ revoked: true, grant_id: grantId }, 200, cors);
}

// ============ GET /api/v1/agent-inbox — Fetch pending items ============

export async function handleFetchAgentInbox(request, env, ctx, cors) {
  const auth = await requireAuth(request, env, ctx);
  if (!auth || auth.role !== 'user') {
    return errorResponse('Unauthorized', 401, cors);
  }

  const url = new URL(request.url);
  const grantId = url.searchParams.get('grant_id'); // Optional: filter by grant

  let query, params;
  if (grantId) {
    // Verify ownership
    const grant = await env.DB.prepare(
      'SELECT grant_id FROM agent_grants WHERE grant_id = ?1 AND dlk = ?2'
    ).bind(grantId, auth.data_lookup_key).first();

    if (!grant) {
      return errorResponse('Grant not found', 404, cors);
    }

    query = 'SELECT grant_id, item_id, enc, ct, received_at FROM agent_inbox WHERE grant_id = ?1 ORDER BY received_at ASC';
    params = [grantId];
  } else {
    query = 'SELECT grant_id, item_id, enc, ct, received_at FROM agent_inbox WHERE dlk = ?1 ORDER BY received_at ASC';
    params = [auth.data_lookup_key];
  }

  const result = await env.DB.prepare(query).bind(...params).all();

  return jsonResponse({
    items: result.results || [],
    count: result.results?.length || 0
  }, 200, cors);
}

// ============ POST /api/v1/agent-inbox/ack — Acknowledge items ============

export async function handleAckAgentInbox(request, env, ctx, cors) {
  const auth = await requireAuth(request, env, ctx);
  if (!auth || auth.role !== 'user') {
    return errorResponse('Unauthorized', 401, cors);
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return errorResponse('Invalid JSON', 400, cors);
  }

  if (!Array.isArray(body.items) || body.items.length === 0) {
    return errorResponse('items array required', 400, cors);
  }

  // Each item: { grant_id, item_id }
  // Verify ownership of all grants first
  const grantIds = [...new Set(body.items.map(i => i.grant_id))];
  
  for (const grantId of grantIds) {
    const grant = await env.DB.prepare(
      'SELECT grant_id FROM agent_grants WHERE grant_id = ?1 AND dlk = ?2'
    ).bind(grantId, auth.data_lookup_key).first();

    if (!grant) {
      return errorResponse(`Grant ${grantId} not found or not owned`, 403, cors);
    }
  }

  // Delete items (batch)
  let deleted = 0;
  for (const item of body.items) {
    const result = await env.DB.prepare(
      'DELETE FROM agent_inbox WHERE grant_id = ?1 AND item_id = ?2 AND dlk = ?3'
    ).bind(item.grant_id, item.item_id, auth.data_lookup_key).run();

    if (result.meta?.changes) {
      deleted += result.meta.changes;
    }
  }

  return jsonResponse({ deleted }, 200, cors);
}
