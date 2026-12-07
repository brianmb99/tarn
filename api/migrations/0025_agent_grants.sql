-- 0025_agent_grants.sql — Agent write access (slim v1, protocol §11)
--
-- A user hands an external agent (CLI, MCP server) a revocable agent key.
-- The agent can only drop HPKE-sealed items into the user's agent inbox;
-- the user's app later fetches, opens, processes, and acks them.
--
-- Tarn stores only SHA-256(secret). Items are sealed client-side to a
-- per-grant X25519 inbox key whose private half lives only in the user's
-- encrypted `tarn-agent-grants-v1` record. The AAD binds
-- (app, grant_id, item_id), so the server cannot move items between grants.
--
-- Caps (constants in src/agent-grants.js) are enforced atomically: a single
-- conditional UPDATE reserves the counters and the item INSERTs run in the
-- same D1 batch transaction, gated on that reservation's token.

CREATE TABLE IF NOT EXISTS agent_grants (
  grant_id      TEXT PRIMARY KEY,        -- base64url(16 random bytes)
  dlk           TEXT NOT NULL,
  app           TEXT NOT NULL,
  secret_hash   TEXT NOT NULL,           -- hex SHA-256 of the 32 raw secret bytes
  items_used    INTEGER NOT NULL DEFAULT 0,
  day           TEXT NOT NULL,           -- UTC YYYY-MM-DD that day_count belongs to
  day_count     INTEGER NOT NULL DEFAULT 0,
  created_at    INTEGER NOT NULL,
  expires_at    INTEGER,
  revoked_at    INTEGER,
  last_used_at  INTEGER,
  reserve_token TEXT                     -- last submit reservation; gates its INSERTs
);
CREATE INDEX IF NOT EXISTS idx_agent_grants_owner ON agent_grants(dlk, app, revoked_at);

CREATE TABLE IF NOT EXISTS agent_inbox (
  seq          INTEGER PRIMARY KEY AUTOINCREMENT,  -- fetch cursor
  grant_id     TEXT NOT NULL,
  dlk          TEXT NOT NULL,
  app          TEXT NOT NULL,
  item_id      TEXT NOT NULL,
  enc          TEXT NOT NULL,                      -- base64url HPKE enc (32 bytes)
  ct           TEXT NOT NULL,                      -- base64url HPKE ciphertext
  received_at  INTEGER NOT NULL,
  UNIQUE (grant_id, item_id)
);
CREATE INDEX IF NOT EXISTS idx_agent_inbox_owner ON agent_inbox(dlk, app, seq);
