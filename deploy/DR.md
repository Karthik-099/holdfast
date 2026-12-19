# Holdfast backup, restore and key escrow

Holdfast keeps all state in PostgreSQL: agents, runs, verdicts, findings, the audit log, and stored secrets
(sealed with the encryption key). A database backup without its keys restores everything **except** those
secrets: agent credentials, connector tokens and webhook secrets come back unreadable. Back up both, separately.

| What | Where it lives | Lose it and... |
|---|---|---|
| Database | PostgreSQL (managed, bundled StatefulSet, or CloudNativePG) | you lose history, findings, audit trail |
| `secrets.encryption_key` (`HOLDFAST_ENCRYPTION_KEY`) | your Secret store | stored credentials are unrecoverable; re-enter every one |
| `secrets.old_encryption_keys` | your Secret store | rows not yet re-wrapped since the last rotation are unreadable |
| `secrets.kms` key (AWS KMS / GCP KMS / Azure Key Vault / Vault Transit) | the KMS | same as losing the encryption key, for every secret sealed under it |
| `job_signing_key` (+ `job_signing_previous_key`) | your Secret store (derived from the encryption key when unset) | every runner refuses new jobs until re-enrolled |
| Runner evidence signing key | runner `state_dir/signing.key`, or `signing.kms` | new evidence carries a new key; old evidence stays verifiable only if you kept the public key |

## Targets

Pick numbers you will actually drill. Reasonable defaults:

| Deployment | RPO (data you may lose) | RTO (time to serve again) |
|---|---|---|
| CloudNativePG with WAL archiving (`cnpg.enabled`) | ~5 minutes (WAL segment switch, `archive_timeout`) | 30–60 min for a few GB, dominated by base backup download + WAL replay |
| Managed PostgreSQL with PITR (RDS, Cloud SQL, Azure) | provider's PITR granularity (typically 5 min) | provider restore time + 15 min to repoint Holdfast |
| Nightly `pg_dump` only | up to 24 h | dump size / restore throughput; minutes for a typical install |
| Bundled StatefulSet (`postgresql.enabled`) | whatever your volume snapshots give you | evaluation only: do not run production on it |

What an RPO gap costs: runs and verdicts in the gap are gone (re-run the suite), findings opened in the gap
reopen on the next breach, and audit entries in the gap are missing. The audit chain makes that gap visible
instead of silent: see [Verify the audit chain](#verify-the-audit-chain-after-a-restore).

While Holdfast is down, releases that call the gate **fail closed** (`holdfast gate` exits 2; the Argo, Flagger,
GitLab, Jenkins and Azure DevOps templates in `examples/cicd` all treat that as "do not ship"). Have a documented,
audited break-glass for emergencies rather than switching gates to warn mode under pressure.

## Logical backups: pg_dump / pg_restore

Works with any PostgreSQL. Take them even with PITR: they are portable across major versions and providers.

```sh
# Backup: custom format, compressed, no ownership so it restores into any role layout.
pg_dump --format=custom --no-owner --no-privileges \
  --file="holdfast-$(date -u +%Y%m%dT%H%M%SZ).dump" \
  "postgres://hf_backup:REDACTED@db.example.com:5432/holdfast?sslmode=verify-full"
```

Use a role with read access to every table. Row-level security applies to non-owners, so either dump as the
schema owner (`hf_app`) or as a role with `BYPASSRLS`; a dump taken by an ordinary role silently omits rows.
Encrypt the dump at rest (`age`, `gpg`, or a bucket with SSE-KMS) and store it apart from the keys.

```sh
# Restore into an empty database owned by the application role.
createdb --owner=hf_app holdfast_restore
pg_restore --no-owner --role=hf_app --exit-on-error --jobs=4 \
  --dbname="postgres://hf_app:REDACTED@db.example.com:5432/holdfast_restore" holdfast-20261218T020000Z.dump

# Schema check: nothing pending means the dump matches this release's migrations.
HOLDFAST_DATABASE_URL=postgres://hf_app:REDACTED@db.example.com:5432/holdfast_restore \
  holdfast-server migrate --dry-run
```

`migrate --dry-run` lists each pending migration with its SHA-256 and applies nothing. Pending migrations after a
restore are normal when the dump is older than the running release: they apply on the next start.

The application role must not be a superuser and must not have `BYPASSRLS`, or tenant isolation does not apply.

## CloudNativePG: point-in-time restore

With `cnpg.enabled=true` the chart creates a 3-instance cluster that archives WAL continuously and takes a daily
base backup (`cnpg.backup.*`) to S3. Failover of a lost pod or node is automatic; you need this section for logical
damage (bad migration, mass deletion) or the loss of the whole cluster.

CNPG reads `bootstrap` only when a Cluster is created, and refuses to archive into a non-empty folder, so a restore
is a new cluster with a new `serverName`.

**Drill (non-destructive): restore into a separate release**

```sh
helm install holdfast-drill deploy/helm/holdfast -n holdfast-drill --create-namespace \
  --set cnpg.enabled=true \
  --set cnpg.backup.destinationPath=s3://holdfast-backups/prod \
  --set cnpg.backup.serverName=holdfast-drill-db \
  --set cnpg.recovery.enabled=true \
  --set cnpg.recovery.sourceServerName=holdfast-db \
  --set cnpg.recovery.targetTime=2026-12-18T09:30:00Z \
  --set existingSecret=holdfast-drill-keys     # HOLDFAST_ENCRYPTION_KEY (+ old keys / KMS) from escrow
kubectl -n holdfast-drill get cluster holdfast-drill-db -w   # wait for "Cluster in healthy state"
```

The S3 credential Secret (`cnpg.backup.s3Credentials.secretName`) must exist in the drill namespace too.

**Real restore of release `holdfast`**

1. Stop writers: `kubectl -n holdfast scale deploy/holdfast --replicas=0`. Gates now fail closed.
2. Note the target time: just before the damage, in UTC, from the audit log or application logs.
3. Delete the damaged cluster (base backups and WAL in S3 are untouched; check `kubectl get backups` first):
   `kubectl -n holdfast delete cluster holdfast-db`
4. Recreate it from the archive, archiving under a new name:

   ```sh
   helm upgrade holdfast deploy/helm/holdfast -n holdfast --reuse-values \
     --set cnpg.recovery.enabled=true \
     --set cnpg.recovery.sourceServerName=holdfast-db \
     --set cnpg.recovery.targetTime=2026-12-18T09:30:00Z \
     --set cnpg.backup.serverName=holdfast-db-r1
   ```

5. When the cluster is healthy, run `holdfast-server migrate --dry-run` against it, verify the audit chain (below),
   then scale the server back up. Keep `recovery.*` set: it is ignored on an existing cluster, and clearing it would
   only matter if the Cluster were recreated. Record the new `serverName`; the next restore uses it as
   `sourceServerName`.
6. Take an on-demand backup right away (`kubectl cnpg backup holdfast-db`) so the new timeline has a base backup.

Managed databases: use the provider's PITR into a new instance, then change `HOLDFAST_DATABASE_URL` in
`existingSecret` and roll the Deployment. Everything from step 5 applies.

## Verify the audit chain after a restore

The audit log is hash-chained. Restoring to a point in time truncates the chain cleanly; tampering or a partial
restore breaks it. Holdfast signs each org's chain head every `evidence.checkpoints.interval` and exports it to
`evidence.checkpoints.export` (S3 Object Lock, GCS bucket retention, Azure immutable blob or a directory):

```sh
curl -fsS "$HOLDFAST_URL/api/v1/evidence/key" > evidence.pem   # compare with the key id you escrowed
holdfast audit export -o audit.jsonl                            # HOLDFAST_URL + HOLDFAST_TOKEN (auditor role is enough)
holdfast audit verify --log audit.jsonl --checkpoints /mnt/escrow/holdfast-checkpoints/<org-id> --key evidence.pem
```

What to expect after a PITR: the restored chain verifies up to the restore point, and checkpoints taken after the
target time cannot be matched (the entries they cover were not restored), which tells you what was lost. Any other
mismatch, a checkpoint that the restored chain contradicts, means the backup itself is not trustworthy: stop and
investigate before serving. To check a restore, verify against only the checkpoints signed before the restore
target (copy them to a separate directory); the command exits 1 and names the first entry that disagrees.

Keep checkpoints somewhere the database's operators cannot rewrite (object lock / WORM bucket).

## Restore drill checklist

Run quarterly, and after any change to backups, keys or the chart. Write down the times; they are your real RTO.

- [ ] Backups are recent: newest CNPG `Backup` is `completed` and under 26 h old; WAL archiving shows no errors
      (`kubectl cnpg status holdfast-db`); latest `pg_dump` exists and decrypts.
- [ ] Keys retrieved from escrow by someone other than the person who stored them (two-person rule).
- [ ] Restore into an isolated namespace or database (never over production).
- [ ] `holdfast-server migrate --dry-run` runs; pending migrations are explained.
- [ ] Server starts with the escrowed keys and logs no decryption errors (the start-up re-wrap touches every stored
      secret); run one agent's test to confirm its stored credential decrypts.
- [ ] `holdfast audit verify --log audit.jsonl --checkpoints DIR --key evidence.pem` passes against the checkpoints signed before the restore point.
- [ ] A gate call returns a decision: `HOLDFAST_URL=https://holdfast-drill.example.com holdfast gate --agent support-bot`.
- [ ] A runner enrolled against production would not accept jobs from the drill (different job-signing key, or the
      drill has no runners): drills must never attack real agents.
- [ ] Tear down the drill; record RPO achieved, RTO achieved, and every manual step that surprised you.

## Key escrow

### Principles

- Escrow keys **separately** from backups: different system, different people. A stolen backup plus its key is a
  full breach of every stored credential.
- Split custody for the root material: e.g. the encryption key in a vault that needs two approvers, or Shamir
  shares (`ssss`, Vault's unseal model) held by named people.
- Record, next to each key: what it protects, when it became primary, and which backups need it.
- Test retrieval in every drill. An escrow nobody has opened is not an escrow.

### `secrets.encryption_key` and `secrets.old_encryption_keys`

`HOLDFAST_ENCRYPTION_KEY` is 32 random bytes, base64 (`openssl rand -base64 32`). Escrow the exact string.

Rotation keeps backups restorable only if you keep the old key until no backup still needs it:

1. Escrow the new key first.
2. Deploy with `encryption_key=<new>` and `old_encryption_keys=<previous>` (comma-separated).
   At start-up the server re-wraps every stored secret under the new key.
3. Keep `<previous>` in `old_encryption_keys` **and in escrow** until every backup taken before step 2 has aged out
   of retention (e.g. 30 days for the default `cnpg.backup.retentionPolicy`). Restoring an older backup needs it.
4. Then remove it from configuration; destroy the escrowed copy only after the longest retention (including
   offline `pg_dump` archives) has passed.

When unset, the job-signing key is derived from the encryption key, so rotating the encryption key also rotates
job signing: set `job_signing_key` explicitly before rotating, or plan the runner re-pin below.

### KMS envelope encryption (`secrets.kms`)

With `secrets.kms` set, each stored secret is sealed with a data key (DEK) that the KMS key wraps; only wrapped DEKs
are in the database. What to escrow is therefore **access to the key, not the key**:

- **Record, don't export:** provider, full key identifier (AWS key ARN, not just an alias; GCP
  `projects/.../cryptoKeys/K`; Azure key URL with version; Vault Transit mount and key name), region, and the
  account/project/subscription that owns it. Store this with the runbook.
- **Permissions:** document and back up the IAM policy, key policy or Vault policy that grants the server's
  identity encrypt/decrypt (AWS `kms:Encrypt`, `kms:Decrypt`, `kms:GenerateDataKey`; GCP
  `roles/cloudkms.cryptoKeyEncrypterDecrypter`; Azure `wrapKey`/`unwrapKey`; Vault `transit/encrypt`,
  `transit/decrypt`). A restore into a new cluster needs a workload identity that holds these, so keep the grant in
  infrastructure-as-code.
- **Break-glass principal:** a second, normally unused principal with decrypt rights, its credentials in your
  highest-trust escrow, so a lost workload identity does not lock you out.
- **Deletion protection:** AWS KMS keys have a 7–30 day pending-deletion window (use 30); GCP destroys versions
  after a scheduled-destruction period (raise it from the default where policy allows); Azure Key Vault needs soft
  delete **and purge protection** enabled; for Vault Transit set `deletion_allowed=false` and back up Vault itself
  (`vault operator raft snapshot save`). Alert on any schedule-deletion or disable event.
- **Rotation:** use the provider's automatic key rotation where it keeps the same key identifier; old key versions stay able to decrypt, so backups remain
  restorable. Never disable or destroy a version while a retained backup's DEKs are wrapped under it.
- **Exportable Vault Transit keys:** if you made the key exportable, its backup (`vault read transit/backup/KEY`)
  is as sensitive as the plaintext encryption key; escrow it under split custody, or better, keep it non-exportable.
- **Never escrow plaintext DEKs.** They are never written by Holdfast; do not add tooling that extracts them. The
  only plaintext key to escrow is `encryption_key` / `old_encryption_keys`, which still decrypt rows sealed before
  KMS was enabled. Keep those in escrow until the start-up re-wrap has moved every row under KMS **and** the backups
  from before then have expired.

### Job-signing key (`job_signing_key`, `job_signing_previous_key`)

The control plane signs every leased run; runners pin its public key at enrolment and refuse jobs that do not
verify. Escrow the private key (base64 Ed25519 seed or PKCS#8 PEM) like the encryption key.

- Restoring with the same key: runners keep working with no action.
- Rotating: set the new key as `job_signing_key` and the old one as `job_signing_previous_key`; the old key endorses
  the new one so pinned runners follow the rotation. Remove the previous key only when every runner has polled since.
- Lost key: runners must be re-enrolled against the new public key. Do not lower `require_signed_jobs` on runners to
  get around it.

### Runner signing keys

Each runner signs its evidence (in-toto attestations) with `state_dir/signing.key`, or with a non-exportable KMS key
via `signing.kms`.

- Prefer `signing.kms`: nothing to escrow but the key reference and its permissions, as above.
- With a file key, `state_dir` must be on a persistent volume and backed up with the same care as the encryption
  key; or accept that a lost runner gets a new key and re-enrolls.
- Always archive the **public** keys (they are in the evidence and in Holdfast). Old evidence stays verifiable as
  long as you have the public key that signed it, even if the private key is gone.
