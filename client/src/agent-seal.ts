/**
 * agent-seal.ts — agent write access primitives (protocol §11).
 *
 * Standalone entry point (`tarn-client/agent-seal`): agent CLIs import this
 * to parse an agent key, seal items, and submit them, without loading the
 * rest of the SDK. Its only dependency is `@hpke/core`.
 *
 * HPKE base mode, RFC 9180: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
 * AES-256-GCM, info = "tarn-agent-inbox-v1",
 * aad = u32be(len app) || app || u32be(len grant_id) || grant_id
 *       || u32be(len item_id) || item_id            (UTF-8 strings)
 *
 * Agent key: "tarnak1." || base64url(layout), no padding, where layout is
 *   grant_id   16 bytes
 *   secret     32 bytes  (the bearer secret)
 *   inbox_pub  32 bytes  (X25519 public key)
 *   app_len     1 byte   (1-255)
 *   app        app_len bytes, UTF-8
 */

import {
  CipherSuite,
  DhkemX25519HkdfSha256,
  HkdfSha256,
  Aes256Gcm,
} from '@hpke/core';

export const AGENT_KEY_PREFIX = 'tarnak1.';
export const AGENT_INBOX_HPKE_INFO = 'tarn-agent-inbox-v1';
/** Server limit on an item's stored ciphertext (`ct`, AEAD tag included). */
export const MAX_AGENT_CIPHERTEXT_BYTES = 8 * 1024;
/** Largest plaintext that seals within MAX_AGENT_CIPHERTEXT_BYTES. */
export const MAX_AGENT_PLAINTEXT_BYTES = MAX_AGENT_CIPHERTEXT_BYTES - 16;
export const MAX_AGENT_ITEMS_PER_REQUEST = 100;

const GRANT_ID_BYTES = 16;
const SECRET_BYTES = 32;
const X25519_KEY_BYTES = 32;
const FIXED_LAYOUT_BYTES = GRANT_ID_BYTES + SECRET_BYTES + X25519_KEY_BYTES + 1;
const MAX_APP_BYTES = 255;
const MAX_AGENT_KEY_LENGTH =
  AGENT_KEY_PREFIX.length + Math.ceil(((FIXED_LAYOUT_BYTES + MAX_APP_BYTES) * 4) / 3);
const ITEM_ID_RE = /^[A-Za-z0-9_.:-]{1,128}$/;
const B64URL_RE = /^[A-Za-z0-9_-]*$/;

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER_FATAL = new TextDecoder('utf-8', { fatal: true });

const suite = new CipherSuite({
  kem: new DhkemX25519HkdfSha256(),
  kdf: new HkdfSha256(),
  aead: new Aes256Gcm(),
});

export class AgentKeyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AgentKeyError';
  }
}

export type AgentKey = {
  /** base64url of 16 bytes. */
  grantId: string;
  /** base64url of the 32-byte bearer secret. */
  secret: string;
  /** Raw 32-byte X25519 inbox public key. */
  inboxPublicKey: Uint8Array;
  app: string;
};

export type SealedAgentItem = { item_id: string; enc: string; ct: string };

// ============ base64url ============

export function bytesToBase64Url(bytes: Uint8Array): string {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * Strict base64url decode. Returns null unless `s` is unpadded base64url and
 * the canonical encoding of its bytes.
 */
export function base64UrlToBytesStrict(s: string): Uint8Array | null {
  if (typeof s !== 'string' || !B64URL_RE.test(s) || s.length % 4 === 1) return null;
  let bin: string;
  try {
    bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4));
  } catch {
    return null;
  }
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return bytesToBase64Url(out) === s ? out : null;
}

function decodeFixed(s: string, len: number, what: string): Uint8Array {
  const b = base64UrlToBytesStrict(s);
  if (!b || b.length !== len) throw new AgentKeyError(`${what} must be ${len} bytes of base64url`);
  return b;
}

function appBytesOf(app: string): Uint8Array {
  if (typeof app !== 'string') throw new AgentKeyError('app must be a string');
  const b = TEXT_ENCODER.encode(app);
  if (b.length < 1 || b.length > MAX_APP_BYTES) {
    throw new AgentKeyError(`app must be 1-${MAX_APP_BYTES} UTF-8 bytes`);
  }
  return b;
}

// ============ AGENT KEY ============

export function encodeAgentKey(key: AgentKey): string {
  const grant = decodeFixed(key.grantId, GRANT_ID_BYTES, 'grantId');
  const secret = decodeFixed(key.secret, SECRET_BYTES, 'secret');
  if (!(key.inboxPublicKey instanceof Uint8Array) || key.inboxPublicKey.length !== X25519_KEY_BYTES) {
    throw new AgentKeyError(`inboxPublicKey must be ${X25519_KEY_BYTES} bytes`);
  }
  const app = appBytesOf(key.app);
  const out = new Uint8Array(FIXED_LAYOUT_BYTES + app.length);
  out.set(grant, 0);
  out.set(secret, GRANT_ID_BYTES);
  out.set(key.inboxPublicKey, GRANT_ID_BYTES + SECRET_BYTES);
  out[FIXED_LAYOUT_BYTES - 1] = app.length;
  out.set(app, FIXED_LAYOUT_BYTES);
  return AGENT_KEY_PREFIX + bytesToBase64Url(out);
}

/** Parse an agent key. Throws AgentKeyError on any deviation from the v1 format. */
export function parseAgentKey(agentKey: string): AgentKey {
  if (typeof agentKey !== 'string') throw new AgentKeyError('agent key must be a string');
  const s = agentKey.trim();
  const version = /^tarnak(\d+)\./.exec(s);
  if (!version) throw new AgentKeyError('not a Tarn agent key (expected "tarnak1." prefix)');
  if (version[1] !== '1') throw new AgentKeyError(`unsupported agent key version ${version[1]}`);
  if (s.length > MAX_AGENT_KEY_LENGTH) throw new AgentKeyError('agent key too long');

  const bytes = base64UrlToBytesStrict(s.slice(AGENT_KEY_PREFIX.length));
  if (!bytes) throw new AgentKeyError('agent key body is not canonical base64url');
  if (bytes.length < FIXED_LAYOUT_BYTES + 1) throw new AgentKeyError('agent key too short');
  const appLen = bytes[FIXED_LAYOUT_BYTES - 1] ?? 0;
  if (appLen < 1 || bytes.length !== FIXED_LAYOUT_BYTES + appLen) {
    throw new AgentKeyError('agent key length does not match its app length');
  }
  let app: string;
  try {
    app = TEXT_DECODER_FATAL.decode(bytes.subarray(FIXED_LAYOUT_BYTES));
  } catch {
    throw new AgentKeyError('agent key app is not valid UTF-8');
  }
  return {
    grantId: bytesToBase64Url(bytes.subarray(0, GRANT_ID_BYTES)),
    secret: bytesToBase64Url(bytes.subarray(GRANT_ID_BYTES, GRANT_ID_BYTES + SECRET_BYTES)),
    inboxPublicKey: bytes.slice(GRANT_ID_BYTES + SECRET_BYTES, FIXED_LAYOUT_BYTES - 1),
    app,
  };
}

// ============ HPKE ============

export function buildAgentItemAAD(app: string, grantId: string, itemId: string): Uint8Array {
  const parts = [TEXT_ENCODER.encode(app), TEXT_ENCODER.encode(grantId), TEXT_ENCODER.encode(itemId)];
  const out = new Uint8Array(parts.reduce((n, p) => n + 4 + p.length, 0));
  const view = new DataView(out.buffer);
  let off = 0;
  for (const p of parts) {
    view.setUint32(off, p.length, false);
    off += 4;
    out.set(p, off);
    off += p.length;
  }
  return out;
}

/** Fresh X25519 inbox keypair as raw 32-byte keys. */
export async function generateInboxKeyPair(): Promise<{ publicKey: Uint8Array; privateKey: Uint8Array }> {
  const kp = await suite.kem.generateKeyPair();
  return {
    publicKey: new Uint8Array(await suite.kem.serializePublicKey(kp.publicKey)),
    privateKey: new Uint8Array(await suite.kem.serializePrivateKey(kp.privateKey)),
  };
}

function assertItemId(itemId: string): void {
  if (typeof itemId !== 'string' || !ITEM_ID_RE.test(itemId)) {
    throw new Error('itemId must be 1-128 chars of [A-Za-z0-9_.:-]');
  }
}

/**
 * Seal one item for the grant named by `agentKey`. `itemId` is the
 * idempotency key: resubmitting the same id while the item is still waiting
 * is a no-op.
 */
export async function sealAgentItem(
  agentKey: string | AgentKey,
  itemId: string,
  plaintext: Uint8Array | string,
): Promise<SealedAgentItem> {
  const key = typeof agentKey === 'string' ? parseAgentKey(agentKey) : agentKey;
  assertItemId(itemId);
  const pt = typeof plaintext === 'string' ? TEXT_ENCODER.encode(plaintext) : plaintext;
  if (!(pt instanceof Uint8Array)) throw new Error('plaintext must be a Uint8Array or string');
  if (pt.length > MAX_AGENT_PLAINTEXT_BYTES) {
    throw new Error(`plaintext exceeds ${MAX_AGENT_PLAINTEXT_BYTES} bytes`);
  }
  const recipientPublicKey = await suite.kem.deserializePublicKey(key.inboxPublicKey);
  const { ct, enc } = await suite.seal(
    { recipientPublicKey, info: TEXT_ENCODER.encode(AGENT_INBOX_HPKE_INFO) },
    pt,
    buildAgentItemAAD(key.app, key.grantId, itemId),
  );
  return {
    item_id: itemId,
    enc: bytesToBase64Url(new Uint8Array(enc)),
    ct: bytesToBase64Url(new Uint8Array(ct)),
  };
}

/**
 * Open a sealed item with the grant's inbox private key. Throws if the key,
 * the ciphertext, or any AAD field (app, grant_id, item_id) doesn't match
 * what the agent sealed.
 */
export async function openAgentItem(opts: {
  inboxPrivateKey: Uint8Array;
  app: string;
  grantId: string;
  itemId: string;
  enc: string;
  ct: string;
}): Promise<Uint8Array> {
  const enc = base64UrlToBytesStrict(opts.enc);
  const ct = base64UrlToBytesStrict(opts.ct);
  if (!enc || enc.length !== X25519_KEY_BYTES) throw new Error('enc must be 32 bytes of base64url');
  if (!ct) throw new Error('ct must be base64url');
  const recipientKey = await suite.kem.deserializePrivateKey(opts.inboxPrivateKey);
  const pt = await suite.open(
    { recipientKey, enc, info: TEXT_ENCODER.encode(AGENT_INBOX_HPKE_INFO) },
    ct,
    buildAgentItemAAD(opts.app, opts.grantId, opts.itemId),
  );
  return new Uint8Array(pt);
}

// ============ SUBMIT ============

/**
 * Remaining capacity. `lifetime`, `daily` and `waiting` belong to the grant;
 * `account_waiting` is shared by every grant on the account.
 */
export type AgentRemaining = {
  lifetime: number;
  daily: number;
  waiting: number;
  account_waiting: number;
};

export type AgentSubmitResult = {
  accepted: number;
  duplicate: number;
  remaining: AgentRemaining | null;
};

export class AgentSubmitError extends Error {
  readonly status: number;
  readonly body: unknown;
  constructor(status: number, body: unknown) {
    const msg = body && typeof body === 'object' && 'error' in body
      ? String((body as { error: unknown }).error)
      : `HTTP ${status}`;
    super(`agent submit failed (${status}): ${msg}`);
    this.name = 'AgentSubmitError';
    this.status = status;
    this.body = body;
  }
}

/**
 * POST sealed items to `${apiBase}/api/v1/agent-inbox/<grant_id>/items`.
 * An empty `items` is the status check: it writes nothing and consumes no
 * caps (see getAgentKeyStatus).
 */
export async function submitAgentItems(opts: {
  apiBase: string;
  agentKey: string | AgentKey;
  items: SealedAgentItem[];
  fetch?: typeof fetch;
}): Promise<AgentSubmitResult> {
  const key = typeof opts.agentKey === 'string' ? parseAgentKey(opts.agentKey) : opts.agentKey;
  if (!Array.isArray(opts.items) || opts.items.length > MAX_AGENT_ITEMS_PER_REQUEST) {
    throw new Error(`items must contain 0-${MAX_AGENT_ITEMS_PER_REQUEST} sealed items`);
  }
  const doFetch = opts.fetch ?? fetch;
  const res = await doFetch(
    `${opts.apiBase.replace(/\/+$/, '')}/api/v1/agent-inbox/${key.grantId}/items`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${key.secret}` },
      body: JSON.stringify({ items: opts.items }),
    },
  );
  let body: unknown = null;
  try { body = await res.json(); } catch { /* non-JSON error body */ }
  if (res.status !== 200) throw new AgentSubmitError(res.status, body);
  return body as AgentSubmitResult;
}

/**
 * Check that an agent key is live and read its remaining capacity, without
 * writing anything. Throws AgentSubmitError (403) for a wrong, revoked or
 * expired key.
 */
export async function getAgentKeyStatus(opts: {
  apiBase: string;
  agentKey: string | AgentKey;
  fetch?: typeof fetch;
}): Promise<AgentRemaining> {
  const res = await submitAgentItems({ ...opts, items: [] });
  if (!res.remaining) throw new AgentSubmitError(200, res);
  return res.remaining;
}
