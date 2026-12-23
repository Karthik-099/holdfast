-- Re-verify or roll back for mitigations (internal/server/fixes.go). A verification rerun that is INCONCLUSIVE, or
-- HELD with weak or unknown evidence, proves nothing: the fix becomes not_verified (never verified).
ALTER TABLE finding_fixes DROP CONSTRAINT finding_fixes_status_check;
ALTER TABLE finding_fixes ADD CONSTRAINT finding_fixes_status_check
  CHECK (status IN ('pending_approval','applied','rejected','verifying','verified','failed','not_verified'));
