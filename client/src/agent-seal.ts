/**
 * agent-seal.ts — HPKE sealing for agent inbox items.
 *
 * This module can be imported standalone by agent CLIs without pulling in
 * the full Tarn SDK. Uses @hpke/core for HPKE base mode with the same
 * suite as Tarn sharing: DHKEM-X25519, HKDF-SHA-256, AES-256-GCM.
 */

import {
  CipherSuite,
  DhkemX25519HkdfSha256,
  HkdfSha256,
  Aes256Gcm,
} from '@hpke/core';

const suite = new CipherSuite({
  kem: new DhkemX25519HkdfSha256(),
  kdf: new HkdfSha256(),
  aead: new Aes256Gcm(),
});

/**
 * Seal a payload to an inbox public key using HPKE base mode.
 *
 * @param payload - The plaintext data to seal (Uint8Array)
 * @param inboxPubKey - The inbox public key (32 bytes, X25519)
 * @param info - HPKE info string (should be "tarn-agent-inbox-v1")
 * @param aad - Additional authenticated data (should be `app || grant_id || item_id`)
 * @returns { enc: string, ct: string } - Base64-encoded encapsulated key and ciphertext
 */
export async function sealAgentItem(
  payload: Uint8Array,
  inboxPubKey: Uint8Array,
  info: string,
  aad: Uint8Array
): Promise<{ enc: string; ct: string }> {
  if (inboxPubKey.length !== 32) {
    throw new Error('inboxPubKey must be 32 bytes (X25519 public key)');
  }

  const infoBytes = new TextEncoder().encode(info);
  
  const sender = await suite.createSenderContext({
    recipientPublicKey: inboxPubKey as any,
    info: infoBytes as any,
  });

  const ctBuffer = await sender.seal(payload, aad);
  const ct = new Uint8Array(ctBuffer as ArrayBuffer);

  return {
    enc: bytesToBase64(new Uint8Array(sender.enc as ArrayBuffer)),
    ct: bytesToBase64(ct),
  };
}

/**
 * Open (decrypt) a sealed agent item.
 *
 * @param enc - Base64-encoded encapsulated key
 * @param ct - Base64-encoded ciphertext
 * @param inboxPrivKey - The inbox private key (32 bytes, X25519)
 * @param info - HPKE info string (should be "tarn-agent-inbox-v1")
 * @param aad - Additional authenticated data (should be `app || grant_id || item_id`)
 * @returns Uint8Array - The decrypted plaintext
 */
export async function openAgentItem(
  enc: string,
  ct: string,
  inboxPrivKey: Uint8Array,
  info: string,
  aad: Uint8Array
): Promise<Uint8Array> {
  if (inboxPrivKey.length !== 32) {
    throw new Error('inboxPrivKey must be 32 bytes (X25519 private key)');
  }

  const encBytes = base64ToBytes(enc);
  const ctBytes = base64ToBytes(ct);
  const infoBytes = new TextEncoder().encode(info);

  const recipient = await suite.createRecipientContext({
    recipientKey: inboxPrivKey as any,
    enc: encBytes as any,
    info: infoBytes as any,
  });

  const plainBuffer = await recipient.open(ctBytes as any, aad as any);
  return new Uint8Array(plainBuffer as ArrayBuffer);
}

/**
 * Build the AAD (additional authenticated data) for an agent inbox item.
 * Format: app || grant_id || item_id (length-prefixed)
 */
export function buildAgentItemAAD(
  app: string,
  grantId: string,
  itemId: string
): Uint8Array {
  const appBytes = new TextEncoder().encode(app);
  const grantBytes = new TextEncoder().encode(grantId);
  const itemBytes = new TextEncoder().encode(itemId);

  const totalLen = 4 + appBytes.length + 4 + grantBytes.length + 4 + itemBytes.length;
  const aad = new Uint8Array(totalLen);
  let offset = 0;

  // Write app (length-prefixed)
  new DataView(aad.buffer).setUint32(offset, appBytes.length, false);
  offset += 4;
  aad.set(appBytes, offset);
  offset += appBytes.length;

  // Write grant_id (length-prefixed)
  new DataView(aad.buffer).setUint32(offset, grantBytes.length, false);
  offset += 4;
  aad.set(grantBytes, offset);
  offset += grantBytes.length;

  // Write item_id (length-prefixed)
  new DataView(aad.buffer).setUint32(offset, itemBytes.length, false);
  offset += 4;
  aad.set(itemBytes, offset);

  return aad;
}

// ============ ENCODING HELPERS ============

function bytesToBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== 'undefined') {
    // Node.js
    return Buffer.from(bytes).toString('base64');
  } else {
    // Browser
    const binary = String.fromCharCode(...bytes);
    return btoa(binary);
  }
}

function base64ToBytes(base64: string): Uint8Array {
  if (typeof Buffer !== 'undefined') {
    // Node.js
    return new Uint8Array(Buffer.from(base64, 'base64'));
  } else {
    // Browser
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }
}
