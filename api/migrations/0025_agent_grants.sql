-- 0025_agent_grants.sql — Agent write access (slim v1)
--
-- Background: Bookish wants a user to give an external agent (e.g. a CLI) a
-- revocable key that can drop encrypted items into the user's inbox. The user's
-- app later fetches them, decrypts them, writes real entries, and acks.
--
-- Agent key = grant_id + bearer secret + inbox public key. Tarn stores only
-- a hash of the secret (constant-time compare). Items are HPKE-sealed to the
-- inbox public key, with `grant_id|item_id` bound inside the encryption
-- (AAD/info), so the server can't move items between grants.
--
-- Fixed server constants (see src/routes/agent-grants.js):
-- - 10,000 items lifetime and 3,000/day per key
-- - 5,000 waiting items cap per grant
-- - 10 active keys per account
-- - No expiry by default (revocable)
-- - Waiting items kept while key is active
-- - Per-IP rate limit on bad secrets
-- - Cache revocation like sessions (5-second isolate TTL)

CREATE TABLE IF NOT EXISTS agent_grants (
  grant_id TEXT PRIMARY KEY,
  dlk TEXT NOT NULL,
  app TEXT NOT NULL,
  secret_hash TEXT NOT NULL,
  items_used INTEGER NOT NULL DEFAULT 0,
  day_count INTEGER NOT NULL DEFAULT 0,
  day TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  revoked_at INTEGER,
  last_used_at INTEGER,
  expires_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_agent_grants_dlk ON agent_grants(dlk);
CREATE INDEX IF NOT EXISTS idx_agent_grants_revoked ON agent_grants(revoked_at);

CREATE TABLE IF NOT EXISTS agent_inbox (
  grant_id TEXT NOT NULL,
  dlk TEXT NOT NULL,
  item_id TEXT NOT NULL,
  enc TEXT NOT NULL,
  ct TEXT NOT NULL,
  received_at INTEGER NOT NULL,
  PRIMARY KEY (grant_id, item_id)
);
CREATE INDEX IF NOT EXISTS idx_agent_inbox_dlk ON agent_inbox(dlk);
CREATE INDEX IF NOT EXISTS idx_agent_inbox_received ON agent_inbox(received_at);
