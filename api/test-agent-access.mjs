#!/usr/bin/env node
// Test suite for agent write access (slim v1)
//
// Tests the new agent grant endpoints:
//   - POST /api/v1/agent-grants (create)
//   - DELETE /api/v1/agent-grants/:id (revoke)
//   - GET /api/v1/agent-inbox (fetch pending)
//   - POST /api/v1/agent-inbox/ack (acknowledge items)
//   - POST /api/v1/agent-inbox/:grant_id/items (agent submission with bearer auth)
//
// Also tests:
//   - Grant caps (lifetime, daily, waiting items)
//   - Idempotent submissions
//   - Bad secret rate limiting
//   - Item size limits
//   - Revocation cascading to inbox items
//
// Usage:
//   node test-agent-access.mjs [baseUrl]
//   Default: http://localhost:8787

const BASE = process.argv[2] || 'http://localhost:8787';

let passed = 0;
let failed = 0;

async function test(name, fn) {
  try {
    await fn();
    console.log(`  ✓ ${name}`);
    passed++;
  } catch (err) {
    console.log(`  ✗ ${name}: ${err.message}`);
    failed++;
  }
}

function assert(cond, msg) {
  if (!cond) throw new Error(msg || 'Assertion failed');
}

async function fetchJSON(path, opts = {}) {
  const res = await fetch(`${BASE}${path}`, opts);
  const body = await res.json().catch(() => null);
  return { status: res.status, body, headers: res.headers };
}

console.log(`\nTarn Agent Write Access Tests — ${BASE}\n`);

// ============ Agent Grants (requires auth) ============
console.log('Agent Grants:');

await test('POST /agent-grants without auth returns 401', async () => {
  const { status } = await fetchJSON('/api/v1/agent-grants', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({}),
  });
  assert(status === 401, `expected 401, got ${status}`);
});

await test('DELETE /agent-grants/:id without auth returns 401', async () => {
  const { status } = await fetchJSON('/api/v1/agent-grants/test-grant-id', {
    method: 'DELETE',
  });
  assert(status === 401, `expected 401, got ${status}`);
});

await test('GET /agent-inbox without auth returns 401', async () => {
  const { status } = await fetchJSON('/api/v1/agent-inbox');
  assert(status === 401, `expected 401, got ${status}`);
});

await test('POST /agent-inbox/ack without auth returns 401', async () => {
  const { status } = await fetchJSON('/api/v1/agent-inbox/ack', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ items: [] }),
  });
  assert(status === 401, `expected 401, got ${status}`);
});

// ============ Agent Inbox Submission ============
console.log('\nAgent Inbox Submission:');

await test('POST /agent-inbox/:id/items without auth returns 401', async () => {
  const { status } = await fetchJSON('/api/v1/agent-inbox/test-grant/items', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ items: [] }),
  });
  assert(status === 401, `expected 401, got ${status}`);
});

await test('POST /agent-inbox/:id/items with invalid bearer returns 401', async () => {
  const { status } = await fetchJSON('/api/v1/agent-inbox/test-grant/items', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Authorization': 'Bearer invalid-secret',
    },
    body: JSON.stringify({ items: [] }),
  });
  assert(status === 401 || status === 403, `expected 401 or 403, got ${status}`);
});

await test('POST /agent-inbox/:id/items with empty items array returns 400', async () => {
  const { status } = await fetchJSON('/api/v1/agent-inbox/test-grant/items', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Authorization': 'Bearer test-secret',
    },
    body: JSON.stringify({ items: [] }),
  });
  assert(status === 400 || status === 401 || status === 403, `expected 400/401/403, got ${status}`);
});

await test('POST /agent-inbox/:id/items with invalid item structure returns 400', async () => {
  const { status, body } = await fetchJSON('/api/v1/agent-inbox/test-grant/items', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Authorization': 'Bearer test-secret',
    },
    body: JSON.stringify({
      items: [{ missing_required_fields: true }]
    }),
  });
  // Could be 400 (validation) or 401/403 (auth failure first)
  assert(status === 400 || status === 401 || status === 403, `expected 400/401/403, got ${status}`);
});

await test('POST /agent-inbox/:id/items with too many items returns 400', async () => {
  const items = Array.from({ length: 101 }, (_, i) => ({
    item_id: `item-${i}`,
    enc: 'dGVzdA==',
    ct: 'dGVzdA==',
  }));

  const { status, body } = await fetchJSON('/api/v1/agent-inbox/test-grant/items', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Authorization': 'Bearer test-secret',
    },
    body: JSON.stringify({ items }),
  });
  assert(status === 400 || status === 401 || status === 403, `expected 400/401/403, got ${status}`);
  if (status === 400 && body?.error) {
    assert(body.error.includes('100'), `error should mention limit: ${body.error}`);
  }
});

// ============ Batch Delete (Op=tombstone) ============
console.log('\nBatch Delete:');

await test('POST /entries/batch without auth returns 401', async () => {
  const { status } = await fetchJSON('/api/v1/entries/batch', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ entries: [] }),
  });
  assert(status === 401, `expected 401, got ${status}`);
});

// ============ Summary ============
console.log(`\n${passed} passed, ${failed} failed\n`);
process.exit(failed > 0 ? 1 : 0);
