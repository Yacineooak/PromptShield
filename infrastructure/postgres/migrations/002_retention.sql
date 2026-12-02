-- Explicit retention: events older than the configured window are deleted by
-- `SELECT promptshield_purge_events(<days>)` (schedule with pg_cron or an
-- external job). Default policy documented in docs/security/data-handling.md: 30 days.
CREATE OR REPLACE FUNCTION promptshield_purge_events(retention_days INTEGER DEFAULT 30)
RETURNS INTEGER
LANGUAGE plpgsql
AS $$
DECLARE
  removed INTEGER;
BEGIN
  IF retention_days < 1 THEN
    RAISE EXCEPTION 'retention_days must be >= 1';
  END IF;
  DELETE FROM security_events WHERE occurred_at < now() - make_interval(days => retention_days);
  GET DIAGNOSTICS removed = ROW_COUNT;
  RETURN removed;
END;
$$;

-- Least privilege: an application role that can only insert and read events.
-- Managed databases often deny CREATEROLE; that must not block startup.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'promptshield_app') THEN
    CREATE ROLE promptshield_app NOLOGIN;
  END IF;
  GRANT SELECT, INSERT ON security_events TO promptshield_app;
EXCEPTION WHEN insufficient_privilege THEN
  RAISE NOTICE 'promptshield_app role not created (insufficient privilege); grant least-privilege access manually';
END
$$;
