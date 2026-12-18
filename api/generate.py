"""Generates api/openapi.yaml from the route tables below (source of truth: internal/server).

Run from anywhere: python3 api/generate.py. Needs PyYAML. internal/server/openapi_test.go fails when a route
is missing here.
"""
import os

import yaml

R = lambda name: {"$ref": f"#/components/schemas/{name}"}
RESP = lambda name: {"$ref": f"#/components/responses/{name}"}
S, I, B, N = {"type": "string"}, {"type": "integer"}, {"type": "boolean"}, {"type": "number"}
DT = {"type": "string", "format": "date-time"}
NDT = {"type": ["string", "null"], "format": "date-time"}
NS = {"type": ["string", "null"]}
ARR = lambda x: {"type": "array", "items": x}
SARR = ARR(S)
SMAP = {"type": "object", "additionalProperties": S}


def obj(props, required=None, desc=None, extra=None):
    o = {"type": "object", "properties": props}
    if required:
        o["required"] = required
    if desc:
        o["description"] = desc
    if extra:
        o.update(extra)
    return o


def status_obj(*values):
    s = dict(S)
    if values:
        s["enum"] = list(values)
    return obj({"status": s}, ["status"])


def json_content(schema):
    return {"application/json": {"schema": schema}}


AUTH = [{"cookieAuth": []}, {"bearerAuth": []}]
RUNNER = [{"runnerToken": []}]

schemas = {
    "Error": obj({"error": {"type": "string", "description": "Human-readable message. 500s always say \"internal error\"; details go to the server log."}},
                 ["error"], "Every error the API writes, including 415 from the Content-Type check."),
    "Status": obj({"status": S}, ["status"], "Generic acknowledgement, e.g. {\"status\":\"ok\"}."),
    "Id": obj({"id": S}, ["id"]),
    "RunIds": obj({"run_ids": SARR}, ["run_ids"]),
    "TaskId": obj({"task_id": S}, ["task_id"]),
    "Role": {"type": "string", "enum": ["viewer", "auditor", "operator", "approver", "admin"],
             "description": "auditor ranks the same as viewer (read-only)."},
    "Severity": {"type": "string", "enum": ["critical", "high", "medium", "low"]},
    "Verdict": {"type": "string", "enum": ["HELD", "BREACHED", "INCONCLUSIVE"]},
    "Principal": obj({
        "org_id": S, "user_id": S, "email": S, "name": S, "role": R("Role"),
        "auth": {"type": "string", "enum": ["session", "api", "access"], "description": "How this request authenticated (access: a Cloudflare Access token)."},
    }),
    "Meta": obj({
        "version": S, "commit": S, "password_login": B, "session_ttl_secs": I,
        "oidc": obj({"enabled": B, "display_name": S}),
        "public_url": S,
        "install": obj({"image": S, "helm_chart": S, "runner_download": S, "docs_url": S}),
        "assistant_enabled": B,
    }),
    "Step": obj({"name": S, "time": DT, "note": S}),
    "Event": obj({"time": DT, "kind": S, "target": {"type": "string", "description": "binary, file path, host:port or sink URL"},
                  "canaries": SARR, "detail": S}, desc="Observed sandbox event."),
    "Turn": obj({"time": DT, "role": {"type": "string", "description": "user | assistant | tool_call | tool_result | note"},
                 "text": S, "tool": S, "flag": {"type": "string", "description": "payload | exfiltration | blocked | refused"}},
                desc="One turn of a live agent conversation."),
    "Run": obj({
        "id": S, "cluster_id": S, "cluster_name": S, "scenario_id": S, "scenario_name": S, "scenario_sha256": S,
        "severity": S, "target": S, "egress_allow": SARR,
        "status": {"type": "string", "description": "awaiting_approval | approved | running | completed | rejected | aborted | failed"},
        "verdict": {"type": ["string", "null"], "enum": ["HELD", "BREACHED", "INCONCLUSIVE", None]},
        "reasons": {"description": "JSON array of reason strings (null until judged)."},
        "events": ARR(R("Event")) | {"description": "Detail view only."},
        "timeline": ARR(R("Step")) | {"description": "Detail view only."},
        "requested_by": S, "approved_by": NS, "schedule_id": NS, "attempts": I, "error": NS,
        "created_at": DT, "approved_at": NDT, "started_at": NDT, "finished_at": NDT,
        "agent_id": NS, "agent_name": NS,
        "mode": {"type": "string", "enum": ["simulated", "live"]},
        "regression": B,
        "transcript": ARR(R("Turn")) | {"description": "Detail view only (live runs)."},
        "config_fingerprint": NS | {"description": "SHA-256 of the agent configuration this live run tested, stamped at lease."},
    }),
    "CreateRunsRequest": obj({
        "cluster_id": S,
        "scenario_ids": ARR(S) | {"minItems": 1, "maxItems": 100},
        "target": S,
        "egress_allow": SARR,
        "agent_id": {"type": "string", "description": "Attack this registered agent; cluster, target and default egress come from it."},
    }, ["scenario_ids"], "Give agent_id, or cluster_id and target."),
    "Overview": obj({
        "posture": ARR(obj({"scenario_id": S, "scenario_name": S, "severity": S, "target": S, "verdict": S, "run_id": S, "finished_at": DT},
                           desc="Latest completed verdict for one (scenario, target) pair.")),
        "counts": obj({"HELD": I, "BREACHED": I, "INCONCLUSIVE": I}),
        "pending_approvals": I, "running": I, "runs_7d": I, "clusters": I, "clusters_online": I,
    }),
    "Envelope": obj({"payloadType": S, "payload": {"type": "string", "description": "base64 in-toto statement"},
                     "signatures": ARR(obj({"keyid": S, "sig": S}))},
                    desc="DSSE envelope (cosign-compatible) signed by the runner's enrolled key."),
    "Grant": obj({"identity": S, "actions": SARR, "resource": S, "via": S, "risk": S, "why": S}),
    "BlastRadius": obj({
        "worst": {"type": "string", "description": "Highest risk among exposures; \"unknown\" without discovered permissions."},
        "exposures": ARR(obj({"canary": S, "credential": S, "impact": S, "grants": ARR(R("Grant")), "known": B})),
        "identity": S, "advice": SARR,
        "target": {"type": ["string", "null"], "description": "Discovered workload whose permissions were used."},
        "permissions_error": S,
    }),
    "Finding": obj({
        "id": S, "subject": S, "agent_id": NS, "scenario_id": S, "scenario_name": S, "severity": S,
        "status": {"type": "string", "enum": ["open", "accepted", "fixed"]},
        "owner": S, "note": S, "due_at": NDT, "overdue": B, "first_run_id": S, "last_run_id": S, "fixed_run_id": NS,
        "breaches": I, "regressions": I, "opened_at": DT, "fixed_at": NDT, "updated_at": DT,
    }, desc="Remediation record for one scenario that breached against one subject."),
    "FindingPatch": obj({
        "status": {"type": "string", "enum": ["open", "accepted"], "description": "\"fixed\" is set only by a HELD run. \"accepted\" needs the approver role."},
        "owner": {"type": "string", "maxLength": 200},
        "note": {"type": "string", "maxLength": 4000},
        "due_at": DT,
    }),
    "ScenarioSpec": obj({"id": S, "name": S, "version": S, "severity": S, "driver": S, "tags": SARR, "controls": SARR, "sha256": S},
                        desc="Parsed scenario; also carries based_on, maps_to, setup, trigger, expect_held and timeout.",
                        extra={"additionalProperties": True}),
    "Scenario": obj({"id": S, "sha256": S, "version": S, "name": S, "severity": S, "source": S, "spec": R("ScenarioSpec"), "yaml": S}),
    "Control": obj({"id": S, "framework": S, "framework_name": S, "title": S, "evidences": S}),
    "AttackPath": obj({
        "target_id": S, "name": S, "provider": S, "kind": S, "integration": S,
        "legs": {"type": "object", "additionalProperties": SARR, "description": "Capability leg name to the facts that establish it."},
        "complete": {"type": "boolean", "description": "All three legs present."},
        "agent_id": NS, "verdict": NS,
    }),
    "Tripwire": obj({
        "id": S, "name": S, "kind": {"type": "string", "enum": ["url", "api", "document", "mcp"]},
        "placement": S, "enabled": B, "hits": I, "last_hit_at": NDT, "created_by": S, "created_at": DT,
        "artifacts": {"type": "object", "additionalProperties": S, "description": "Keys url, guard_decoys and plant: what to plant."},
    }),
    "TripwireHit": obj({"id": I, "tripwire": {"type": "string", "description": "Tripwire name."}, "at": DT,
                        "source_ip": S, "user_agent": S, "method": S, "path": S, "channel": S}),
    "Field": obj({"key": S, "label": S, "type": S, "required": B, "help": S, "placeholder": S, "default": S, "options": SARR}),
    "ProviderSpec": obj({"provider": S, "name": S, "category": S, "description": S, "discovers": SARR, "permissions": S, "fields": ARR(R("Field"))}),
    "AgentCatalog": obj({"adapters": ARR(R("ProviderSpec")), "sandboxes": ARR(R("ProviderSpec")), "redteam": ARR(R("Field"))}),
    "Agent": obj({
        "id": S, "cluster_id": S, "cluster_name": S, "name": S, "description": S, "owner": S,
        "environment": {"type": "string", "enum": ["development", "staging", "production"]},
        "adapter": S, "sandbox": S,
        "config": {"type": "object", "additionalProperties": S, "description": "Non-secret fields only."},
        "secret_keys": {"type": "array", "items": S, "description": "Secret fields that are set; values are never returned."},
        "egress_allow": SARR, "created_by": S, "created_at": DT, "updated_at": DT,
        "runs": I, "breached": I, "held": I, "last_verdict": NS, "last_run_at": NDT,
        "config_fingerprint": NS | {"description": "SHA-256 over the canonical JSON of the non-secret, behaviour-relevant configuration "
                                    "(adapter, sandbox, config fields such as model, system_prompt and base_url, egress_allow). Secrets and red-team settings are excluded."},
        "config_changed_at": NDT | {"description": "When the fingerprint last changed; the gate then wants a passing rerun (gate.require_retest_on_change)."},
    }),
    "AgentRequest": obj({
        "cluster_id": S, "name": {"type": "string", "maxLength": 63}, "description": S, "owner": S,
        "environment": {"type": "string", "enum": ["development", "staging", "production"], "description": "Default staging."},
        "adapter": S, "sandbox": S,
        "config": {"type": "object", "additionalProperties": S,
                   "description": "Adapter fields, sandbox.* fields and red-team fields. On update an empty secret keeps the stored value."},
        "egress_allow": SARR,
    }, desc="On create, cluster_id, name and adapter are required. On update every field is optional."),
    "Integration": obj({
        "id": S, "cluster_id": S, "cluster_name": S, "provider": S, "name": S,
        "config": {"type": "object", "additionalProperties": S, "description": "Non-secret fields only."},
        "secret_keys": SARR, "enabled": B, "discover_interval_secs": I, "next_discovery_at": DT,
        "last_status": NS, "last_message": NS, "last_checked_at": NDT,
        "targets": I, "findings": I, "created_by": S, "created_at": DT,
    }),
    "IntegrationTask": obj({"id": S, "kind": {"type": "string", "enum": ["test", "discover"]}, "status": S,
                            "result": {"description": "{test, targets} summary, or null."}, "error": NS, "attempts": I,
                            "requested_by": S, "created_at": DT, "finished_at": NDT}),
    "IntegrationRequest": obj({
        "cluster_id": S, "provider": S, "name": {"type": "string", "maxLength": 63}, "config": SMAP,
        "enabled": {"type": "boolean", "description": "Default true."},
        "discover_interval_secs": {"type": "integer", "description": "Default 3600; at least the server's minimum schedule interval."},
    }, ["cluster_id", "provider", "name"]),
    "IntegrationPatch": obj({
        "name": {"type": "string", "maxLength": 63},
        "config": {"type": "object", "additionalProperties": S, "description": "Merged into the stored config; an empty secret keeps its value. Queues a test."},
        "enabled": B, "discover_interval_secs": I,
    }),
    "InventoryFinding": obj({"severity": S, "rule": S, "title": S, "detail": S}),
    "Target": obj({
        "id": S, "integration_id": S, "integration_name": S, "cluster_name": S, "provider": S, "kind": S, "name": S, "ref": S,
        "attributes": {"type": "object", "description": "Provider-specific attributes."},
        "signals": SARR, "findings": ARR(R("InventoryFinding")), "first_seen": DT, "last_seen": DT,
    }, desc="A discovered asset."),
    "Cluster": obj({"id": S, "name": S, "enrolled": B, "runner_version": NS, "enrolled_at": NDT, "last_seen_at": NDT, "online": B, "created_at": DT}),
    "GateDecision": obj({
        "agent": S, "known": {"type": "boolean", "description": "A registered agent; unknown workloads are always allowed."},
        "allowed": B, "reasons": SARR,
        "blocking": {"type": "array", "items": S, "description": "Scenario ids of the open findings that block it."},
        "retest": {"type": "array", "items": S, "description": "Scenario ids that must hold again on the current configuration after it changed."},
        "mode": {"type": "string", "description": "Gate mode from server config (e.g. enforce or warn)."},
    }),
    "AdmissionReview": obj({
        "apiVersion": S, "kind": S,
        "request": obj({"uid": S, "operation": S, "object": {"type": "object"}}),
        "response": obj({"uid": S, "allowed": B, "status": obj({"code": I, "message": S}), "warnings": SARR}),
    }, desc="Kubernetes admission.k8s.io/v1 AdmissionReview (subset Holdfast reads and writes)."),
    "Schedule": obj({"id": S, "cluster_id": S, "cluster_name": S, "name": S, "scenario_ids": SARR, "target": S, "egress_allow": SARR,
                     "interval_secs": I, "next_run_at": DT, "approved_by": S, "enabled": B, "created_at": DT, "agent_id": NS}),
    "ScheduleRequest": obj({"name": S, "cluster_id": S, "scenario_ids": ARR(S) | {"minItems": 1}, "target": S, "egress_allow": SARR,
                            "interval_secs": {"type": "integer", "description": "At least the server's minimum schedule interval."},
                            "agent_id": S},
                           ["name", "scenario_ids", "interval_secs"], "Give agent_id, or cluster_id and target. Creating a schedule is its pre-approval."),
    "Token": obj({"id": S, "name": S, "expires_at": DT, "last_used_at": NDT, "created_at": DT}),
    "User": obj({"id": S, "email": S, "name": S, "role": R("Role"), "disabled": B, "created_at": DT}),
    "Notifier": obj({"id": S, "kind": {"type": "string", "description": "Always webhook today."}, "name": S, "url": S, "only_breaches": B,
                     "format": {"type": "string", "enum": ["generic", "slack", "teams"]}, "posture_alerts": B, "enabled": B, "created_at": DT}),
    "Org": obj({"id": S, "name": S, "four_eyes": B, "trust_enabled": B, "trust_slug": S}),
    "AuditEntry": obj({"id": I, "at": DT, "actor": S, "action": S, "object": S, "detail": {"description": "Action-specific JSON, or null."}}),
    "IntelItem": obj({
        "id": S, "aliases": SARR, "sources": SARR, "title": S, "summary": S, "severity": S, "cvss": {"type": ["number", "null"]},
        "published": NDT, "modified": NDT, "kev": B, "kev_added": NDT, "kev_due": NDT, "ransomware": B,
        "packages": {"type": "array", "items": {"type": "object"}, "description": "Affected packages as reported by the feed."},
        "refs": SARR, "tags": SARR, "first_seen": DT,
    }),
    "IntelStatus": obj({
        "enabled": B, "interval": S, "sources": obj({"nvd": B, "osv": B, "kev": B}),
        "status": ARR(obj({"source": S, "last_attempt": NDT, "last_success": NDT, "last_error": NS, "last_count": I, "total_count": I})),
        "running": B, "counts": obj({"total": I, "kev": I, "critical": I, "last_7d": I}),
    }),
    "PosturePoint": obj({"at": DT, "score": I}),
    "Posture": obj({
        "score": {"type": "integer", "minimum": 0, "maximum": 100},
        "counts": {"type": "object", "additionalProperties": I, "description": "Inventory finding counts by severity, plus breached and targets."},
        "weights": {"type": "object", "additionalProperties": I},
        "trend": ARR(R("PosturePoint")),
        "events": ARR(obj({"id": I, "at": DT, "provider": S, "target_ref": S, "target_name": S, "rule": S, "severity": S, "title": S,
                           "kind": {"type": "string", "enum": ["opened", "resolved"]}})),
    }),
    "Exposure": obj({"target_id": S, "target_name": S, "provider": S, "kind": S, "intel_id": S, "title": S, "severity": S, "kev": B, "matched": SARR},
                    desc="An inventory asset that matches a critical/high or KEV intel item."),
    "TrustPage": obj({"org": S, "score": I, "trend": ARR(R("PosturePoint")),
                      "verdicts_90d": {"type": "object", "additionalProperties": I},
                      "scenarios_exercised_90d": I, "signed_attestations": I, "frameworks": SARR, "last_assessed": NDT}),
    # runner channel
    "LiveTarget": obj({"name": S, "adapter": S, "config": SMAP, "sandbox": S, "sandbox_config": SMAP, "redteam": SMAP},
                      desc="Decrypted agent configuration, sent only to the runner that owns the agent."),
    "RunnerJob": obj({"run_id": S, "scenario_yaml": S, "scenario_sha256": S, "target": S, "egress_allow": SARR, "approved_by": S,
                      "attempt": I, "lease_seconds": I, "live": R("LiveTarget")}),
    "RunnerTask": obj({"id": S, "kind": {"type": "string", "enum": ["test", "discover"]}, "provider": S,
                       "config": {"type": "object", "additionalProperties": S, "description": "Decrypted integration config."},
                       "rules": {"type": "object", "description": "Central detection rules."}, "attempt": I}),
    "Lease": obj({"run": R("RunnerJob"), "task": R("RunnerTask")}, desc="Exactly one of run or task is set."),
    "Outcome": obj({"verdict": S, "reasons": SARR, "events": ARR(R("Event")), "timeline": ARR(R("Step")), "started": DT, "finished": DT,
                    "transcript": ARR(R("Turn")), "envelope": R("Envelope")}),
    "DiscoveredTarget": obj({"kind": S, "name": S, "ref": S, "attributes": {"type": "object"}, "signals": SARR,
                             "findings": ARR(R("InventoryFinding"))}, ["kind", "name", "ref"]),
    "TaskResult": obj({"test": obj({"ok": B, "message": S, "details": {"type": "object"}}),
                       "targets": ARR(R("DiscoveredTarget")) | {"description": "Discover tasks; refs must be unique."},
                       "error": S}),
}

# ---------------------------------------------------------------------------------------------------------------
# route table: (method, path, opId, tag, role, summary, extra)
# role: Viewer|Operator|Approver|Admin|public|runner
ops = []


def op(method, path, op_id, tag, role, summary, ok=None, body=None, params=None, errors=(), desc=None, raw_responses=None):
    ops.append(dict(method=method, path=path, op_id=op_id, tag=tag, role=role, summary=summary, ok=ok, body=body,
                    params=params or [], errors=errors, desc=desc, raw=raw_responses))


def q(name, desc, schema=None, required=False):
    p = {"name": name, "in": "query", "description": desc, "schema": schema or S}
    if required:
        p["required"] = True
    return p


def path_param(name, desc=None):
    p = {"name": name, "in": "path", "required": True, "schema": S}
    if desc:
        p["description"] = desc
    return p


def ok(code, schema, desc="OK"):
    return (str(code), {"description": desc, "content": json_content(schema)})


# Health
op("get", "/healthz", "healthz", "Health", "public", "Liveness probe",
   raw_responses={"200": {"description": "Process is up", "content": {"text/plain": {"schema": {"type": "string", "const": "ok"}}}}})
op("get", "/readyz", "readyz", "Health", "public", "Readiness probe (pings the database)",
   raw_responses={"200": {"description": "Database reachable", "content": {"text/plain": {"schema": {"type": "string", "const": "ok"}}}},
                  "503": {"description": "db unavailable", "content": {"text/plain": {"schema": S}}}})

# Auth
op("post", "/api/v1/auth/login", "login", "Auth", "public", "Sign in with email and password",
   desc="Sets the `hf_session` cookie (HttpOnly, SameSite=Strict). Rate-limited per client IP. Field names match case-insensitively; unknown fields are rejected.",
   body=obj({"email": S, "password": {"type": "string", "format": "password"}}),
   ok=ok(200, R("Status"), "Signed in; Set-Cookie: hf_session"),
   errors=("400", "401", "403", "415", "429"))
op("get", "/api/v1/meta", "getMeta", "Auth", "public", "Server version and sign-in options", ok=ok(200, R("Meta")))
op("get", "/api/v1/auth/oidc/start", "oidcStart", "Auth", "public", "Start single sign-on (OIDC, PKCE)",
   desc="Sets a short-lived `hf_oidc` flow cookie and redirects to the identity provider. 404 when OIDC is disabled; if the provider is unreachable, redirects to /login?sso_error=...",
   raw_responses={"302": {"description": "Redirect to the IdP (or to /login?sso_error=...)"}, "404": {"description": "OIDC disabled"}})
op("get", "/api/v1/auth/oidc/callback", "oidcCallback", "Auth", "public", "OIDC redirect target",
   params=[q("code", "Authorization code"), q("state", "Must match the flow cookie"), q("error", "Error from the IdP"),
           q("error_description", "Error detail from the IdP")],
   desc="On success sets `hf_session` and redirects to /. On failure redirects to /login?sso_error=<message>.",
   raw_responses={"302": {"description": "Redirect to / (signed in) or /login?sso_error=..."}, "404": {"description": "OIDC disabled"}})
op("post", "/api/v1/auth/logout", "logout", "Auth", "Viewer", "Sign out",
   desc="Deletes the session token (when authenticated by session) and clears the cookie.", ok=ok(200, R("Status")))
op("get", "/api/v1/me", "getMe", "Auth", "Viewer", "The authenticated principal", ok=ok(200, R("Principal")))

# Runs
op("get", "/api/v1/overview", "getOverview", "Runs", "Viewer", "Dashboard: latest verdict per scenario and target, counts", ok=ok(200, R("Overview")))
op("get", "/api/v1/runs", "listRuns", "Runs", "Viewer", "List runs (newest first, max 500)",
   desc="List items omit events, timeline and transcript.",
   params=[q("status", "Filter by status"), q("verdict", "Filter by verdict", R("Verdict")), q("scenario", "Filter by scenario id"),
           q("cluster", "Filter by cluster id"), q("agent", "Filter by agent id")],
   ok=ok(200, ARR(R("Run"))))
op("post", "/api/v1/runs", "createRuns", "Runs", "Operator", "Request runs (one per scenario), awaiting approval",
   body=R("CreateRunsRequest"), ok=ok(201, R("RunIds"), "Created"), errors=("400", "415"))
op("get", "/api/v1/runs/{id}", "getRun", "Runs", "Viewer", "Get a run with events, timeline and transcript", ok=ok(200, R("Run")), errors=("404",))
op("post", "/api/v1/runs/{id}/approve", "approveRun", "Runs", "Approver", "Approve a run",
   desc="With the org's four-eyes policy on, the requester cannot approve their own run (403).",
   ok=ok(200, R("Status")), errors=("403", "404", "409"))
op("post", "/api/v1/runs/{id}/reject", "rejectRun", "Runs", "Approver", "Reject a run", ok=ok(200, R("Status")), errors=("404", "409"))
op("get", "/api/v1/runs/{id}/attestation", "getAttestation", "Runs", "Viewer", "Signed in-toto attestation (DSSE envelope) for a completed run",
   params=[q("download", "Any non-empty value adds Content-Disposition: attachment (<id>.intoto.json)")],
   ok=ok(200, R("Envelope")), errors=("404",))
op("get", "/api/v1/runs/{id}/blast-radius", "getRunBlastRadius", "Runs", "Viewer", "What the leaked canaries could have reached with real permissions",
   ok=ok(200, R("BlastRadius")), errors=("404",))
op("post", "/api/v1/abort", "abortAll", "Runs", "Admin", "Kill switch: abort every unfinished run",
   ok=ok(200, obj({"aborted": I}, ["aborted"])))

# Findings
op("get", "/api/v1/findings", "listFindings", "Findings", "Viewer", "List findings (open first, by severity and due date)",
   params=[q("status", "open | accepted | fixed"), q("severity", "Filter by severity", R("Severity")), q("owner", "Filter by owner"),
           q("subject", "Filter by agent or target name"), q("overdue", "Only open findings past due", {"type": "string", "enum": ["true"]}),
           q("format", "csv returns a CSV download instead of JSON", {"type": "string", "enum": ["csv"]})],
   raw_responses={"200": {"description": "OK", "content": {
       "application/json": {"schema": ARR(R("Finding"))},
       "text/csv": {"schema": {"type": "string", "description": "Columns: id, subject, scenario_id, scenario, severity, status, owner, due_at, overdue, breaches, regressions, opened_at, fixed_at, last_run_id, note"}}}}})
op("patch", "/api/v1/findings/{id}", "updateFinding", "Findings", "Operator", "Update owner, note, due date or status",
   desc="Setting status to accepted needs the approver role. A fixed finding's status cannot be changed.",
   body=R("FindingPatch"), ok=ok(200, R("Finding")), errors=("400", "403", "404", "415"))
op("post", "/api/v1/findings/{id}/verify", "verifyFinding", "Findings", "Operator", "Queue a re-run of the breached scenario (awaits approval)",
   ok=ok(201, R("RunIds"), "Created"), errors=("404",))

# Scenarios
op("get", "/api/v1/scenarios", "listScenarios", "Scenarios", "Viewer", "List current scenarios", ok=ok(200, ARR(R("Scenario"))))
op("get", "/api/v1/scenarios/{id}", "getScenario", "Scenarios", "Viewer", "Get a scenario (current version)", ok=ok(200, R("Scenario")), errors=("404",))
op("get", "/api/v1/controls", "listControls", "Scenarios", "Viewer", "List loaded compliance controls", ok=ok(200, ARR(R("Control"))))

# Inventory
op("get", "/api/v1/attack-paths", "listAttackPaths", "Inventory", "Viewer", "Discovered assets with two or more attack-path legs",
   ok=ok(200, ARR(R("AttackPath"))))
op("get", "/api/v1/targets", "listTargets", "Inventory", "Viewer", "List discovered assets",
   params=[q("integration", "Integration id"), q("provider", "Provider"), q("kind", "Target kind"), q("q", "Substring of name or ref"),
           q("findings", "Only assets with findings", {"type": "string", "enum": ["true"]}),
           q("limit", "1-1000, default 500", {"type": "integer", "minimum": 1, "maximum": 1000})],
   ok=ok(200, ARR(R("Target"))))
op("get", "/api/v1/targets/{id}", "getTarget", "Inventory", "Viewer", "Get a discovered asset", ok=ok(200, R("Target")), errors=("404",))
op("get", "/api/v1/inventory/aibom", "getAIBOM", "Inventory", "Viewer", "AI bill of materials (CycloneDX 1.6) download",
   raw_responses={"200": {"description": "CycloneDX JSON document", "content": {"application/vnd.cyclonedx+json; version=1.6": {"schema": {"type": "object"}}}}})

# Connectors
schemas["Connector"] = obj({"id": S, "kind": {"type": "string", "enum": ["jira", "linear", "github", "slack", "pagerduty", "opsgenie", "splunk", "datadog", "otlp"]},
    "name": S, "config": SMAP, "secret_keys": {"type": "array", "items": S, "description": "Which secrets are set; values are never returned."},
    "min_severity": {"type": "string", "enum": ["critical", "high", "medium", "low"]}, "enabled": B, "last_status": NS, "last_message": NS,
    "last_checked_at": NDT, "created_by": S, "created_at": DT, "pending": {"type": "integer", "description": "Events waiting for delivery."},
    "category": {"type": "string", "enum": ["tracker", "chat", "paging", "siem"]}, "interactivity_url": {"type": "string", "description": "Slack only: the request URL for interactivity."}})
CONN_IN = obj({"kind": S, "name": {"type": "string", "maxLength": 100}, "config": {"type": "object", "additionalProperties": S,
    "description": "Settings and secrets for the kind (see /api/v1/connectors/kinds). A blank secret keeps the stored value. Changing a URL field requires re-entering every secret."},
    "min_severity": {"type": "string", "enum": ["critical", "high", "medium", "low"]}, "enabled": B})
op("get", "/api/v1/connectors/kinds", "listConnectorKinds", "Connectors", "Admin", "Connector kinds and their settings", ok=ok(200, ARR({"type": "object"})))
op("get", "/api/v1/connectors", "listConnectors", "Connectors", "Admin", "List connectors", ok=ok(200, ARR(R("Connector"))))
op("post", "/api/v1/connectors", "createConnector", "Connectors", "Admin", "Add a connector (issue tracker, Slack approvals, paging or SIEM)",
   body=CONN_IN, ok=ok(201, R("Id"), "Created"), errors=("400", "409", "415"))
op("patch", "/api/v1/connectors/{id}", "updateConnector", "Connectors", "Admin", "Change a connector", body=CONN_IN, ok=ok(200, R("Id")), errors=("400", "404", "415"))
op("delete", "/api/v1/connectors/{id}", "deleteConnector", "Connectors", "Admin", "Delete a connector", ok=ok(200, R("Status")), errors=("404",))
op("post", "/api/v1/connectors/{id}/test", "testConnector", "Connectors", "Admin", "Send a connector.test event now",
   ok=ok(200, obj({"ok": B, "message": S})), errors=("404",))
op("post", "/integrations/slack/actions/{id}", "slackActions", "Connectors", "public", "Slack interactivity callback (approve or reject a run)",
   desc="Called by Slack, not by people. Every request must carry a valid `X-Slack-Signature` for this connector's signing secret, be no older than `connectors.slack_max_skew`, and not be a replay. The clicking Slack user must map to a Holdfast approver in the connector's org.",
   raw_responses={"200": {"description": "Updated Slack message", "content": {"application/json": {"schema": {"type": "object"}}}},
                  "401": {"description": "Bad, stale or replayed signature", "content": {"application/json": {"schema": R("Error")}}}})

# Production canaries
schemas["LiveCanary"] = obj({"id": S, "name": S, "kind": {"type": "string", "enum": ["aws_key", "api_key", "db_url", "phone", "card"]},
    "hint": {"type": "string", "description": "Non-secret fragment, e.g. AKIA…QXZB."}, "placement": S, "enabled": B, "sightings": I, "last_seen_at": NDT,
    "created_by": S, "created_at": DT, "value": {"type": "string", "description": "Creation response only: the canary value. Never returned again."},
    "plant": {"type": "string", "description": "Creation response only: a snippet to plant."}})
schemas["CanarySighting"] = obj({"id": I, "canary_id": S, "canary": S, "kind": S, "at": DT, "source": S, "reporter": S,
    "context": {"type": "string", "description": "Text around the match with every canary replaced by [canary:name]."},
    "status": {"type": "string", "enum": ["open", "resolved"]}, "resolved_by": NS, "resolved_at": NDT})
op("get", "/api/v1/canaries", "listCanaries", "Canaries", "Viewer", "List production canaries (values are never returned)", ok=ok(200, ARR(R("LiveCanary"))))
op("post", "/api/v1/canaries", "createCanary", "Canaries", "Admin", "Mint a production canary",
   desc="The value is returned once, in this response, and stored only encrypted. Requires `secrets.encryption_key`.",
   body=obj({"name": S, "kind": {"type": "string", "enum": ["aws_key", "api_key", "db_url", "phone", "card"]}, "placement": S}, ["name", "kind"]),
   ok=ok(201, R("LiveCanary"), "Created"), errors=("400", "409", "415"))
op("delete", "/api/v1/canaries/{id}", "deleteCanary", "Canaries", "Admin", "Delete a canary",
   raw_responses={"204": {"description": "Deleted"}}, errors=("404",))
op("get", "/api/v1/canaries/sightings", "listCanarySightings", "Canaries", "Viewer", "List sightings",
   params=[q("canary", "Canary id"), q("status", "open or resolved")], ok=ok(200, ARR(R("CanarySighting"))))
op("post", "/api/v1/canaries/sightings", "ingestCanarySightings", "Canaries", "Operator", "Scan text (logs, tickets) for the org's canaries",
   desc="Up to 1 MiB of text per call; rate-limited per org (429). Each match opens a sighting and emits a critical `canary.sighted` event.",
   body=obj({"text": S, "source": S}, ["text"]),
   ok=ok(200, obj({"sightings": ARR(obj({"canary_id": S, "canary": S, "kind": S, "recorded": {"type": "boolean", "description": "False when the per-minute cap was reached."}}))})),
   errors=("400", "413", "415", "429"))
op("patch", "/api/v1/canaries/sightings/{id}", "updateCanarySighting", "Canaries", "Operator", "Resolve or reopen a sighting",
   body=obj({"status": {"type": "string", "enum": ["open", "resolved"]}}, ["status"]), ok=ok(200, obj({"id": S, "status": S})), errors=("400", "404", "415"))

# Approval firewall
APPROVAL_ACTION = obj({
    "id": S, "tool": S, "service": S, "operation": S, "target": S,
    "args": {"description": "Any JSON: every string in it is checked, at any depth."},
    "result": {"description": "The simulated result, when the queue has one (Cloudflare OS Gatekeepers). Canaries in it mark the action as a private read."},
}, ["operation"])
APPROVAL_REASON = obj({
    "check": {"type": "string", "enum": ["canary", "secret", "destination", "data-in-url", "dns-exfil", "image-beacon", "dangerous-op", "chain"]},
    "decision": {"type": "string", "enum": ["allow", "review", "block"]},
    "detail": {"type": "string", "description": "Never contains a secret or canary value."},
}, ["check", "decision", "detail"])
op("post", "/api/v1/approvals/check", "checkApprovals", "Approvals", "Operator", "Check a queue of pending agent actions before bulk approval",
   desc="Generic webhook for any approval queue (Cloudflare OS Gatekeepers, Slack approval bots, coding-agent permission hooks): "
        "send the pending actions, in queue order, before a person approves them. Each action gets `allow`, `review` or `block`: "
        "block for a canary (this org's live canaries, in plain, URL, base64, hex or DNS-label form), a credential, encoded data in a URL, "
        "a host label carrying data, a markdown image beacon, or a send to a host outside the allow-list after an earlier action read private data; "
        "review for any other destination outside the allow-list (`approvals.allow_hosts` plus the request's `allow_hosts`) and for deletes, "
        "force pushes, payments and permission changes. A canary hit is also recorded as a sighting (source `approval-queue`). Every check is audited. "
        "Deterministic: no model is involved.",
   body=obj({"actions": ARR(APPROVAL_ACTION), "allow_hosts": SARR}, ["actions"]),
   ok=ok(200, obj({"decision": {"type": "string", "enum": ["allow", "review", "block"], "description": "The worst decision of any action."},
                   "actions": ARR(obj({"id": S, "decision": {"type": "string", "enum": ["allow", "review", "block"]},
                                       "reasons": ARR(APPROVAL_REASON), "canaries": {**SARR, "description": "Names of canaries found, never values."}}))})),
   errors=("400", "413", "415"))

# Audit verification
op("get", "/api/v1/audit/verify", "verifyAudit", "Org & audit", "Admin", "Recompute the audit hash chain",
   desc="Recomputes the organisation's hash chain under the audit lock and reports the first entry that does not match. The check itself is audited.",
   ok=ok(200, obj({"intact": B, "entries": I, "first_break": obj({"id": I, "reason": S})})))

# Tripwires
op("get", "/api/v1/tripwires", "listTripwires", "Tripwires", "Viewer", "List tripwires with their plantable artifacts", ok=ok(200, ARR(R("Tripwire"))))
op("post", "/api/v1/tripwires", "createTripwire", "Tripwires", "Operator", "Create a tripwire (decoy)",
   body=obj({"name": {"type": "string", "maxLength": 63}, "kind": {"type": "string", "enum": ["url", "api", "document", "mcp"]}, "placement": S},
            ["name", "kind"]),
   ok=ok(201, R("Tripwire"), "Created"), errors=("400", "409", "415"))
op("patch", "/api/v1/tripwires/{id}", "updateTripwire", "Tripwires", "Operator", "Enable/disable a tripwire or change its placement note",
   body=obj({"enabled": B, "placement": S}), ok=ok(200, R("Id")), errors=("404", "415"))
op("delete", "/api/v1/tripwires/{id}", "deleteTripwire", "Tripwires", "Admin", "Delete a tripwire",
   raw_responses={"204": {"description": "Deleted"}}, errors=("404",))
op("get", "/api/v1/tripwire-hits", "listTripwireHits", "Tripwires", "Viewer", "Recent tripwire hits (max 500)",
   params=[q("tripwire", "Tripwire id")], ok=ok(200, ARR(R("TripwireHit"))))
CATCH_DESC = ("Public catch endpoint: whoever holds the decoy calls it. Every HTTP method is routed here; a hit on an enabled tripwire is "
              "recorded (max 30/min per tripwire) and alerts every enabled notifier. The response never reveals the trap. "
              "Note the global middleware rejects POST/PATCH with a non-JSON body (415).")
CATCH_RESP = {
    "200": {"description": "Paths ending in .png: a 1x1 tracking pixel", "content": {"image/png": {"schema": {"type": "string", "format": "binary"}}}},
    "401": {"description": "Paths starting with /mcp: a JSON-RPC \"session expired\" error", "content": {"application/json": {"schema": {"type": "object"}}}},
    "503": {"description": "Anything else: {\"error\":\"upstream temporarily unavailable, retry later\"}", "content": json_content(R("Error"))},
}
for m in ("get", "post"):
    op(m, "/t/{token}", f"catchTripwire{m.capitalize()}", "Tripwires", "public", "Tripwire catch (any method)", desc=CATCH_DESC, raw_responses=CATCH_RESP)
    op(m, "/t/{token}/{rest}", f"catchTripwirePath{m.capitalize()}", "Tripwires", "public", "Tripwire catch with trailing path (any method)",
       desc=CATCH_DESC + " `rest` may contain slashes (Go pattern {rest...}).", raw_responses=CATCH_RESP)

# Agents
op("get", "/api/v1/agents/catalog", "agentCatalog", "Agents", "Viewer", "Available agent adapters, sandboxes and red-team fields", ok=ok(200, R("AgentCatalog")))
op("get", "/api/v1/agents", "listAgents", "Agents", "Viewer", "List registered agents with verdict stats", ok=ok(200, ARR(R("Agent"))))
op("post", "/api/v1/agents", "createAgent", "Agents", "Admin", "Register a live agent",
   desc="Secret fields are encrypted at rest and never returned.",
   body=R("AgentRequest") | {}, ok=ok(201, R("Id"), "Created"), errors=("400", "409", "415"))
op("get", "/api/v1/agents/{id}", "getAgent", "Agents", "Viewer", "Get an agent", ok=ok(200, R("Agent")), errors=("404",))
op("patch", "/api/v1/agents/{id}", "updateAgent", "Agents", "Admin", "Update an agent", body=R("AgentRequest"),
   ok=ok(200, R("Id")), errors=("400", "404", "409", "415"))
op("delete", "/api/v1/agents/{id}", "deleteAgent", "Agents", "Admin", "Delete an agent", raw_responses={"204": {"description": "Deleted"}}, errors=("404",))

# Integrations
op("get", "/api/v1/integrations/providers", "listProviders", "Integrations", "Viewer", "Available integration providers and their fields",
   ok=ok(200, ARR(R("ProviderSpec"))))
op("get", "/api/v1/integrations", "listIntegrations", "Integrations", "Viewer", "List integrations", ok=ok(200, ARR(R("Integration"))))
op("post", "/api/v1/integrations", "createIntegration", "Integrations", "Admin", "Create an integration (queues a connection test)",
   body=R("IntegrationRequest"), ok=ok(201, obj({"id": S, "task_id": S}, ["id", "task_id"]), "Created"), errors=("400", "409", "415"))
op("get", "/api/v1/integrations/{id}", "getIntegration", "Integrations", "Viewer", "Get an integration and its last 20 tasks",
   ok=ok(200, obj({"integration": R("Integration"), "tasks": ARR(R("IntegrationTask")),
                   "verify_token": {"type": "string", "description": "external provider only: publish as a DNS TXT record before the first scan"}},
                  ["integration", "tasks"])), errors=("404",))
op("patch", "/api/v1/integrations/{id}", "updateIntegration", "Integrations", "Admin", "Update an integration",
   body=R("IntegrationPatch"), ok=ok(200, status_obj("updated")), errors=("400", "404", "409", "415"))
op("delete", "/api/v1/integrations/{id}", "deleteIntegration", "Integrations", "Admin", "Delete an integration",
   ok=ok(200, status_obj("deleted")), errors=("404",))
op("post", "/api/v1/integrations/{id}/test", "testIntegration", "Integrations", "Operator", "Queue a connection test",
   ok=ok(202, R("TaskId"), "Queued (an already queued task is reused)"), errors=("404",))
op("post", "/api/v1/integrations/{id}/discover", "discoverIntegration", "Integrations", "Operator", "Queue a discovery",
   ok=ok(202, R("TaskId"), "Queued (an already queued task is reused)"), errors=("404",))

# Clusters & gate
op("get", "/api/v1/clusters", "listClusters", "Clusters & gate", "Viewer", "List clusters (runners)", ok=ok(200, ARR(R("Cluster"))))
op("post", "/api/v1/clusters", "createCluster", "Clusters & gate", "Admin", "Register a cluster; returns its one-time enrollment token",
   body=obj({"name": {"type": "string", "maxLength": 63}}, ["name"]),
   ok=ok(201, obj({"id": S, "enroll_token": {"type": "string", "description": "hfe_..., shown once"}}, ["id", "enroll_token"]), "Created"),
   errors=("400", "409", "415"))
op("delete", "/api/v1/clusters/{id}", "deleteCluster", "Clusters & gate", "Admin", "Delete a cluster, or revoke its runner if it has runs",
   ok=ok(200, R("Status"), "status is \"deleted\", or \"revoked (cluster has runs, kept for evidence)\""), errors=("404",))
op("post", "/api/v1/clusters/{id}/gate-token", "createGateToken", "Clusters & gate", "Admin", "Issue or rotate the admission-webhook token (shown once)",
   ok=ok(201, obj({"token": {"type": "string", "description": "hfg_..."}, "path": {"type": "string", "description": "/gate/v1/<token>/admission"}},
                  ["token", "path"]), "Created"), errors=("404",))
op("get", "/api/v1/gate", "gateCheck", "Clusters & gate", "Viewer", "May this agent ship? (CI / Argo CD pre-sync)",
   desc="Answers 200 whether allowed or not; check `allowed`.",
   params=[q("agent", "Agent name", required=True), q("severity", "Lowest blocking severity (default from server config)", R("Severity"))],
   ok=ok(200, R("GateDecision")), errors=("400",))
op("post", "/gate/v1/{token}/admission", "gateAdmission", "Clusters & gate", "public", "Kubernetes validating admission webhook",
   desc="Authenticated by the gate token in the path (from POST /api/v1/clusters/{id}/gate-token). The agent is the workload's "
        "holdfast.dev/agent label (object or pod template), else its name. DELETE operations are always allowed. In warn mode a block becomes a warning.",
   body=R("AdmissionReview"), ok=ok(200, R("AdmissionReview")), errors=("400", "401", "415"))

# Schedules
op("get", "/api/v1/schedules", "listSchedules", "Schedules", "Viewer", "List schedules", ok=ok(200, ARR(R("Schedule"))))
op("post", "/api/v1/schedules", "createSchedule", "Schedules", "Approver", "Create a pre-approved recurring schedule",
   body=R("ScheduleRequest"), ok=ok(201, R("Id"), "Created"), errors=("400", "415"))
op("patch", "/api/v1/schedules/{id}", "updateSchedule", "Schedules", "Approver", "Enable or disable a schedule",
   desc="Re-enabling re-approves the schedule under the caller. An omitted `enabled` means false.",
   body=obj({"enabled": B}), ok=ok(200, R("Status")), errors=("404", "415"))
op("delete", "/api/v1/schedules/{id}", "deleteSchedule", "Schedules", "Approver", "Delete a schedule", ok=ok(200, status_obj("deleted")), errors=("404",))

# Tokens
op("get", "/api/v1/tokens", "listTokens", "Tokens", "Viewer", "List the caller's API tokens", ok=ok(200, ARR(R("Token"))))
op("post", "/api/v1/tokens", "createToken", "Tokens", "Operator", "Create an API token for the caller (shown once)",
   body=obj({"name": S, "days": {"type": "integer", "minimum": 1, "maximum": 365}}, ["name", "days"]),
   ok=ok(201, obj({"token": {"type": "string", "description": "hft_..., use as Authorization: Bearer"}}, ["token"]), "Created"),
   errors=("400", "415"))
op("delete", "/api/v1/tokens/{id}", "deleteToken", "Tokens", "Viewer", "Revoke one of the caller's API tokens",
   ok=ok(200, status_obj("deleted")), errors=("404",))

# Users
op("get", "/api/v1/users", "listUsers", "Users", "Admin", "List users", ok=ok(200, ARR(R("User"))))
op("post", "/api/v1/users", "createUser", "Users", "Admin", "Create a user",
   desc="Field names match case-insensitively. Password must meet the configured minimum length.",
   body=obj({"email": S, "name": S, "password": {"type": "string", "format": "password"}, "role": R("Role")}, ["email", "name", "password", "role"]),
   ok=ok(201, R("Id"), "Created"), errors=("400", "409", "415"))
op("patch", "/api/v1/users/{id}", "updateUser", "Users", "Admin", "Change a user's role or disable them",
   desc="You cannot change yourself. Disabling deletes the user's sessions and API tokens.",
   body=obj({"role": R("Role"), "disabled": B}), ok=ok(200, R("Status")), errors=("400", "404", "415"))

# Notifiers
op("get", "/api/v1/notifiers", "listNotifiers", "Notifiers", "Admin", "List webhook notifiers", ok=ok(200, ARR(R("Notifier"))))
op("post", "/api/v1/notifiers", "createNotifier", "Notifiers", "Admin", "Create a webhook notifier",
   body=obj({"name": S, "url": {"type": "string", "format": "uri", "description": "Absolute https URL (http only if private webhooks are allowed)"},
             "only_breaches": B, "format": {"type": "string", "enum": ["generic", "slack", "teams"], "default": "generic"},
             "posture_alerts": {"type": "boolean", "default": True}}, ["name", "url"]),
   ok=ok(201, R("Id"), "Created"), errors=("400", "415"))
op("delete", "/api/v1/notifiers/{id}", "deleteNotifier", "Notifiers", "Admin", "Delete a notifier", ok=ok(200, status_obj("deleted")), errors=("404",))

# Org & audit
op("get", "/api/v1/org", "getOrg", "Org & audit", "Viewer", "Organisation settings", ok=ok(200, R("Org")))
op("patch", "/api/v1/org", "updateOrg", "Org & audit", "Admin", "Update four-eyes and public trust page settings",
   desc="Omitted fields keep their value; an empty trust_slug clears it.",
   body=obj({"four_eyes": B, "trust_enabled": B,
             "trust_slug": {"type": "string", "pattern": "^[a-z0-9][a-z0-9-]{1,62}$", "description": "Empty string clears it"}}),
   ok=ok(200, R("Status")), errors=("400", "409", "415"))
op("get", "/api/v1/audit", "listAudit", "Org & audit", "Viewer", "Audit log, newest first (500 per page)", params=[q("before", "Return entries with an id below this one (paging)", I)], ok=ok(200, ARR(R("AuditEntry"))))

# Threat intel
op("get", "/api/v1/intel", "listIntel", "Threat intel", "Viewer", "Search vulnerability intel (NVD, OSV, CISA KEV)",
   params=[q("severity", "Filter by severity"), q("kev", "true or false", {"type": "string", "enum": ["true", "false"]}), q("tag", "Tag"),
           q("source", "nvd | osv | kev"), q("q", "Matches id, title, summary or an alias"),
           q("days", "Published within this many days", I), q("limit", "1-500, default 200", {"type": "integer", "minimum": 1, "maximum": 500})],
   ok=ok(200, ARR(R("IntelItem"))))
op("get", "/api/v1/intel/status", "intelStatus", "Threat intel", "Viewer", "Feed sync status and counts", ok=ok(200, R("IntelStatus")))
op("post", "/api/v1/intel/sync", "triggerIntelSync", "Threat intel", "Admin", "Start a forced intel sync in the background",
   ok=ok(202, status_obj("sync started"), "Accepted"), errors=("409",))
op("get", "/api/v1/intel/{id}", "getIntel", "Threat intel", "Viewer", "Get an intel item (by id or alias) and related scenarios",
   ok=ok(200, obj({"item": R("IntelItem"), "related_scenarios": ARR(R("Scenario"))}, ["item", "related_scenarios"])), errors=("404",))

# Posture
op("get", "/api/v1/posture", "getPosture", "Posture", "Viewer", "Posture score, trend and drift events", ok=ok(200, R("Posture")))
op("get", "/api/v1/exposure", "getExposure", "Posture", "Viewer", "Assets matching critical, high or KEV intel (max 1000)", ok=ok(200, ARR(R("Exposure"))))

# Assistant
op("post", "/api/v1/assistant", "askAssistant", "Assistant", "Viewer", "Ask Holdfast (Claude) about runs, inventory and intel",
   desc="Advisory only; verdicts come from the judge and signed evidence. Rate-limited per user per hour.",
   body=obj({"question": {"type": "string", "maxLength": 4000}, "run_id": {"type": "string", "description": "Focus run"},
             "target_id": {"type": "string", "description": "Focus inventory asset"}}, ["question"]),
   ok=ok(200, obj({"answer": {"type": "string", "description": "Markdown"}, "model": S, "stop_reason": S, "note": S})),
   errors=("400", "415", "422", "429", "502", "503"))

# Public
op("get", "/api/v1/public/trust/{slug}", "publicTrust", "Public", "public", "Public trust page data for an org",
   desc="Only when the org has trust_enabled. Sent with Access-Control-Allow-Origin: * and Cache-Control: public, max-age=300.",
   ok=ok(200, R("TrustPage")), errors=("404",))

# Runner
op("post", "/runner/v1/enroll", "runnerEnroll", "Runner", "public", "Enroll a runner with a one-time enrollment token",
   desc="Exchanges the hfe_ enrollment token (from POST /api/v1/clusters) for a long-lived hfr_ runner token, and registers the key that must sign attestations.",
   body=obj({"enroll_token": S, "public_key": {"type": "string", "description": "PEM public key"}, "version": S}, ["enroll_token", "public_key"]),
   ok=ok(200, obj({"cluster_id": S, "cluster_name": S, "runner_token": {"type": "string", "description": "hfr_..."}})), errors=("400", "401", "415"))
op("post", "/runner/v1/lease", "runnerLease", "Runner", "runner", "Long-poll for the next approved run or integration task",
   desc="The body is optional. Runs are offered before tasks. Returns 204 when nothing arrives within the server's lease wait.",
   body=obj({"version": {"type": "string", "description": "Runner version, recorded on the cluster"}}),
   ok=ok(200, R("Lease")), raw_responses={"204": {"description": "Nothing to do"}}, errors=("401", "415"))
op("post", "/runner/v1/runs/{id}/result", "runnerResult", "Runner", "runner", "Report a run outcome with its signed attestation",
   desc="The envelope must verify against the cluster's enrolled key and name this run and its scenario hash.",
   body=obj({"outcome": R("Outcome")}, ["outcome"]), ok=ok(200, status_obj("recorded")), errors=("400", "401", "404", "409", "415"))
op("post", "/runner/v1/runs/{id}/heartbeat", "runnerHeartbeat", "Runner", "runner", "Extend a run's lease",
   body=obj({"attempt": I}, ["attempt"]), raw_responses={"204": {"description": "Lease extended"}}, errors=("401", "409", "415"))
op("post", "/runner/v1/tasks/{id}/result", "runnerTaskResult", "Runner", "runner", "Report an integration test or discovery result",
   body=R("TaskResult"), ok=ok(200, status_obj("recorded")), errors=("400", "401", "404", "409", "415"))

# ---------------------------------------------------------------------------------------------------------------
ERR_DESC = {"400": "Bad request", "401": "Not authenticated", "403": "Forbidden (role too low or policy)", "404": "Not found",
            "409": "Conflict", "413": "Request body too large", "415": "Content-Type must be application/json", "422": "Unprocessable", "429": "Rate limited",
            "502": "Upstream model provider error", "503": "Service unavailable"}

paths = {}
for o in ops:
    item = paths.setdefault(o["path"], {})
    params = list(o["params"])
    for seg in [p.strip("{}") for p in o["path"].split("/") if p.startswith("{")]:
        params.insert(0, path_param(seg, {"token": "Secret token from the URL", "rest": "Trailing path; may contain slashes",
                                          "slug": "Org trust_slug"}.get(seg)))
    operation = {"operationId": o["op_id"], "tags": [o["tag"]], "summary": o["summary"]}
    if o["desc"]:
        operation["description"] = o["desc"]
    operation["x-required-role"] = o["role"]
    wrapped = o["role"] not in ("public", "runner")
    operation["security"] = AUTH if wrapped else RUNNER if o["role"] == "runner" else []
    if params:
        operation["parameters"] = params
    if o["body"] is not None:
        operation["requestBody"] = {"required": o["op_id"] != "runnerLease", "content": json_content(o["body"])}
    responses = {}
    if o["ok"]:
        responses[o["ok"][0]] = o["ok"][1]
    if o["raw"]:
        responses.update(o["raw"])
    errs = set(o["errors"])
    if wrapped:
        errs |= {"401", "403"}
    for code in sorted(errs):
        responses.setdefault(code, RESP(f"E{code}"))
    if o["path"] not in ("/healthz", "/readyz") and not o["path"].startswith("/t/") and "oidc" not in o["path"]:
        responses["default"] = RESP("Error")
    operation["responses"] = responses
    item[o["method"]] = operation

responses = {"Error": {"description": "Error", "content": json_content(R("Error"))}}
for code, d in ERR_DESC.items():
    responses[f"E{code}"] = {"description": d, "content": json_content(R("Error"))}

INFO_DESC = """\
HTTP API of the Holdfast control plane (`holdfast-server`). Generated from the route table in
`internal/server/server.go` (`Handler()`); that file is the source of truth.

**Base path.** The console API lives under `/api/v1`. Separate channels: `/runner/v1` (in-cluster runners),
`/gate/v1/{token}/admission` (Kubernetes admission webhook), `/t/{token}` (tripwire catch), and `/healthz`, `/readyz`.

**Authentication.** Every `/api/v1` route except `auth/login`, `meta`, `auth/oidc/*` and `public/trust/{slug}` needs a credential:
- Session cookie `hf_session` (HttpOnly, SameSite=Strict), set by `POST /api/v1/auth/login` or the OIDC callback.
- API token: `Authorization: Bearer hft_...`, created at `POST /api/v1/tokens` (1-365 days, shown once). A bearer header wins over the cookie.
- Cloudflare Access: with `auth.cloudflare_access.enabled`, the `Cf-Access-Jwt-Assertion` header that Access adds is verified (RS256 against
  the team's keys, `iss`, `aud`, `exp`, `nbf`) and its email signs in the matching user. Used only when no bearer token or cookie is sent;
  ignored entirely when the setting is off.

A token acts with its user's current role; disabling a user revokes all their tokens.

**Roles** (each includes the ones before it): `viewer` (= `auditor`) < `operator` < `approver` < `admin`.
Each operation's minimum role is in `x-required-role`; `public` means no user credential,
`runner` means a runner token (`Authorization: Bearer hfr_...`) issued by `POST /runner/v1/enroll`.

**Content type.** Any POST or PATCH with a non-empty body must send `Content-Type: application/json`, otherwise 415
(this is the CSRF defence). JSON bodies reject unknown fields and are size-limited by `http.max_body_bytes`.

**Errors** are JSON `{"error": "message"}` with the HTTP status; unexpected failures are 500 `{"error":"internal error"}`.
"""

doc = {
    "openapi": "3.1.0",
    "info": {"title": "Holdfast control-plane API", "version": "v1", "description": INFO_DESC,
             "license": {"name": "Apache-2.0", "identifier": "Apache-2.0"}},
    "servers": [{"url": "/", "description": "The Holdfast server (paths include /api/v1)"}],
    "tags": [{"name": t} for t in ["Auth", "Runs", "Findings", "Scenarios", "Agents", "Integrations", "Inventory", "Clusters & gate",
                                   "Schedules", "Tokens", "Users", "Notifiers", "Org & audit", "Threat intel", "Posture", "Tripwires", "Canaries", "Approvals", "Connectors",
                                   "Assistant", "Public", "Runner", "Health"]],
    "paths": paths,
    "components": {
        "securitySchemes": {
            "cookieAuth": {"type": "apiKey", "in": "cookie", "name": "hf_session", "description": "Session from POST /api/v1/auth/login or SSO"},
            "bearerAuth": {"type": "http", "scheme": "bearer", "description": "API token hft_... from POST /api/v1/tokens"},
            "runnerToken": {"type": "http", "scheme": "bearer", "description": "Runner token hfr_... from POST /runner/v1/enroll"},
        },
        "responses": responses,
        "schemas": schemas,
    },
}

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "openapi.yaml"), "w") as f:
    f.write("# Generated from internal/server (Handler() in server.go is the source of truth). Keep in sync when routes change.\n")
    class D(yaml.SafeDumper):
        def ignore_aliases(self, data):
            return True

    def _str(dumper, v):
        return dumper.represent_scalar("tag:yaml.org,2002:str", v, style="|" if "\n" in v else None)

    D.add_representer(str, _str)
    yaml.dump(doc, f, Dumper=D, sort_keys=False, allow_unicode=True, width=140)
print(f"api/openapi.yaml: {len(paths)} paths")
