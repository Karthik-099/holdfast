-- One-click runner re-enrolment after a level 2 kill-switch halt (internal/server/halts.go).
-- halts.revoked_clusters: clusters whose runner credentials the halt revoked; resuming marks them needs_reenroll.
-- clusters.enroll_token_expires_at: re-enrolment tokens are short-lived (NULL: a token from Add cluster, no expiry).
ALTER TABLE halts ADD COLUMN revoked_clusters uuid[] NOT NULL DEFAULT '{}';
ALTER TABLE clusters ADD COLUMN needs_reenroll boolean NOT NULL DEFAULT false,
  ADD COLUMN enroll_token_expires_at timestamptz;
