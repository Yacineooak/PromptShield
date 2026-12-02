-- PromptShield security events.
-- Stores structured, privacy-preserving events only. `payload` is populated
-- only when privacy.retainPayloads is explicitly enabled (opt-in).
CREATE TABLE IF NOT EXISTS security_events (
  id                TEXT PRIMARY KEY,
  occurred_at       TIMESTAMPTZ NOT NULL,
  event_type        TEXT NOT NULL CHECK (event_type IN ('inspection', 'tool_call', 'stream', 'rate_limit', 'false_positive_report')),
  request_id        TEXT NOT NULL,
  principal_ref     TEXT,          -- salted pseudonym, never a raw credential
  conversation_ref  TEXT,          -- salted pseudonym
  direction         TEXT NOT NULL CHECK (direction IN ('input', 'output')),
  mode              TEXT NOT NULL,
  action            TEXT NOT NULL,
  allowed           BOOLEAN NOT NULL,
  score             REAL NOT NULL CHECK (score >= 0 AND score <= 100),
  severity          TEXT NOT NULL,
  categories        TEXT[] NOT NULL DEFAULT '{}',
  detector_ids      TEXT[] NOT NULL DEFAULT '{}',
  rule_ids          TEXT[] NOT NULL DEFAULT '{}',
  duration_ms       REAL NOT NULL,
  degraded          BOOLEAN NOT NULL DEFAULT false,
  segments          JSONB NOT NULL DEFAULT '[]'::jsonb,
  metadata          JSONB,
  payload           JSONB
);

CREATE INDEX IF NOT EXISTS security_events_occurred_at_idx ON security_events (occurred_at DESC);
CREATE INDEX IF NOT EXISTS security_events_severity_idx ON security_events (severity, occurred_at DESC);
CREATE INDEX IF NOT EXISTS security_events_categories_idx ON security_events USING GIN (categories);
CREATE INDEX IF NOT EXISTS security_events_request_idx ON security_events (request_id);
