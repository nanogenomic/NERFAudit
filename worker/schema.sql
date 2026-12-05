-- Cloudflare D1 schema for NERFAudit login-less verified submission intake (nerfaudit.com/api/v1)
-- Apply via: wrangler d1 execute nerfaudit-submissions --remote --file=worker/schema.sql

CREATE TABLE IF NOT EXISTS challenges (
  challenge_id TEXT PRIMARY KEY,
  nonce TEXT NOT NULL,
  pow_bits INTEGER NOT NULL,
  issued_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER,
  ip_hash TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_challenges_expires ON challenges(expires_at);

CREATE TABLE IF NOT EXISTS rate_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  bucket_key TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rate_events_bucket_time ON rate_events(bucket_key, created_at);

CREATE TABLE IF NOT EXISTS submissions (
  submission_id TEXT PRIMARY KEY,
  received_utc TEXT NOT NULL,
  received_epoch INTEGER NOT NULL,
  kind TEXT NOT NULL,
  key_id TEXT NOT NULL,
  pubkey_b64 TEXT NOT NULL,
  identity_level TEXT NOT NULL,
  identity_method TEXT NOT NULL,
  identity_claim TEXT NOT NULL,
  identity_display TEXT NOT NULL,
  identity_verified_json TEXT NOT NULL,
  verification_tier TEXT NOT NULL,
  eligible_independent INTEGER NOT NULL,
  coi_affiliation TEXT NOT NULL,
  coi_detected INTEGER NOT NULL,
  code_tree_sha256 TEXT NOT NULL,
  manifest_match INTEGER NOT NULL,
  payload_sha256 TEXT NOT NULL,
  receipt_sha256 TEXT NOT NULL,
  flags_json TEXT NOT NULL,
  summary_json TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  ip_hash TEXT NOT NULL,
  display_tier TEXT NOT NULL DEFAULT 'verified',
  harness TEXT NOT NULL DEFAULT '',
  model TEXT NOT NULL DEFAULT '',
  llm_grader_id TEXT NOT NULL DEFAULT '',
  llm_grader_json TEXT NOT NULL DEFAULT '{}',
  refusal_split_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_submissions_received ON submissions(received_epoch DESC);
CREATE INDEX IF NOT EXISTS idx_submissions_tier ON submissions(verification_tier, identity_level);
CREATE INDEX IF NOT EXISTS idx_submissions_key ON submissions(key_id);
CREATE INDEX IF NOT EXISTS idx_submissions_payload_sha ON submissions(payload_sha256);
