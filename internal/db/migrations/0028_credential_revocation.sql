-- Credential revocation on the kill switch (internal/server/revoke.go). Two containment actions revoke what a
-- halted agent may still hold: revoke_sessions (AWS role: deny sessions issued before now) and rotate_sa_token
-- (Kubernetes: recreate the workload's ServiceAccount and restart it). With orgs.revoke_on_halt, a level 2+ halt
-- queues them for the agents in its scope (halt_id); a drill queues them as dry runs that change nothing (status
-- checked: the runner confirmed it has the permissions).
ALTER TABLE containments DROP CONSTRAINT containments_action_check;
ALTER TABLE containments ADD CONSTRAINT containments_action_check
  CHECK (action IN ('scale_to_zero','deny_all_netpol','disable_keys','revoke_sessions','rotate_sa_token'));
ALTER TABLE containments DROP CONSTRAINT containments_status_check;
ALTER TABLE containments ADD CONSTRAINT containments_status_check
  CHECK (status IN ('pending','contained','failed','restore_requested','restoring','restored','checked'));
ALTER TABLE containments ADD COLUMN halt_id uuid REFERENCES halts(id) ON DELETE SET NULL,
  ADD COLUMN dry_run boolean NOT NULL DEFAULT false;
CREATE INDEX containments_halt ON containments (halt_id) WHERE halt_id IS NOT NULL;

ALTER TABLE orgs ADD COLUMN revoke_on_halt boolean NOT NULL DEFAULT false;
-- why a level 2+ halt queued no revocations although revoke_on_halt is on (it came from break-glass, a webhook, ...)
ALTER TABLE halts ADD COLUMN revocation_skipped text;

-- A level 2+ halt revokes the runner token, but the runner is what executes the revocations. Its old token is kept
-- (hashed) for a few minutes and accepted only to lease and report this halt's revocation tasks.
ALTER TABLE clusters ADD COLUMN revoke_grace_token_hash bytea, ADD COLUMN revoke_grace_until timestamptz;
