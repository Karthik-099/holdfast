-- Deployment gate: a Kubernetes ValidatingWebhookConfiguration cannot send credentials, so each cluster gets a
-- secret URL token (stored hashed, like runner tokens) that identifies it to the admission endpoint.
ALTER TABLE clusters ADD COLUMN gate_token_hash bytea UNIQUE;
