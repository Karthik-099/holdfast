-- The nonce of a run's current lease (signed jobs v2): a result or refusal carrying another lease's nonce is discarded.
-- NULL for leases signed v1 (runners that do not advertise v2) and for runs never leased.
ALTER TABLE runs ADD COLUMN lease_nonce text;
