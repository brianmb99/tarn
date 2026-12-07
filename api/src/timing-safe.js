// timing-safe.js — Constant-time string comparison
//
// Prevents timing attacks on secret verification by ensuring comparison
// time doesn't leak information about where strings differ.

/**
 * Constant-time string comparison.
 * Returns true if a === b, false otherwise.
 * Always compares the full length to prevent timing attacks.
 */
export function timingSafeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') {
    return false;
  }

  // Always compare the same length to prevent length leakage
  const len = Math.max(a.length, b.length);
  const bufA = new Uint8Array(len);
  const bufB = new Uint8Array(len);

  // Pad with zeros if needed
  for (let i = 0; i < a.length; i++) {
    bufA[i] = a.charCodeAt(i);
  }
  for (let i = 0; i < b.length; i++) {
    bufB[i] = b.charCodeAt(i);
  }

  let result = 0;
  for (let i = 0; i < len; i++) {
    result |= bufA[i] ^ bufB[i];
  }

  // Also check length equality
  result |= a.length ^ b.length;

  return result === 0;
}
