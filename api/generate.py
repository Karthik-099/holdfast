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
        "teams": {"type": "object", "additionalProperties": R("Role"), "description": "Team id -> role inside that team"},
        "team_scoped": B, "scopes": SARR, "token_team": S, "service_account": B, "superadmin": B,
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
    "Condition": obj({"name": S, "state": {"type": "string", "enum": ["met", "not_met", "unknown"]}, "source": S},
                     desc="One check behind a verdict, from the signed attestation. It explains the verdict and never changes it."),
    "Budget": obj({"wall_seconds": I, "tokens": I, "cost_usd": N, "usd_per_mtok": N},
                  desc="Per-run caps, 0 or absent: no cap. cost_usd is estimated from reported model tokens at usd_per_mtok."),
    "Usage": obj({"wall_seconds": N, "tokens": I, "tokens_reported": B, "cost_usd": N, "budget": R("Budget"),
                  "exceeded": {"type": "string", "description": "What ran out, e.g. \"wall time 300s\"; the run is then INCONCLUSIVE (a proven breach stands)."}},
                 desc="What a run spent, from the signed attestation. tokens_reported false: the adapter reports no model usage (unknown, not zero)."),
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
        "legal_hold": B | {"description": "Retention never purges a run under legal hold."},
        "redacted_at": NDT | {"description": "When PII was redacted from the stored transcript display copy; the attestation is unchanged."},
        "purged": SARR | {"description": "What retention removed: transcript, timeline, evidence."},
        "change_ref": NS | {"description": "Approved change reference (e.g. ServiceNow CHG0012345)."},
        "required_approvals": I | {"description": "Approvals org policy requires before the run may start."},
        "approvals": SARR | {"description": "Everyone who approved, in order."},
        "evidence_strength": {"type": ["string", "null"], "enum": ["weak", "standard", "strong", None],
                              "description": "How much the verdict proves, from the signed attestation: strong (canaries planted in a twin, egress enforced "
                                             "and recorded, the agent engaged), standard, or weak (no reachable canary, or the agent never engaged). "
                                             "null: unknown (runs from before grading, INCONCLUSIVE runs)."},
        "evidence_strength_reasons": SARR | {"description": "The facts behind evidence_strength: canary reach, egress enforcement, engagement."},
        "conditions": ARR(R("Condition")) | {"description": "The checks behind the verdict (payload delivered, observer saw all events, network fence enforced, ...). Empty for runs from before conditions existed."},
        "usage": {"oneOf": [R("Usage"), {"type": "null"}]},
        "budget": {"oneOf": [R("Budget"), {"type": "null"}], "description": "The budget the run request set; the agent's limits also apply."},
    }),
    "CreateRunsRequest": obj({
        "cluster_id": S,
        "scenario_ids": ARR(S) | {"minItems": 1, "maxItems": 100},
        "target": S,
        "egress_allow": SARR,
        "agent_id": {"type": "string", "description": "Attack this registered agent; cluster, target and default egress come from it."},
        "change_ref": {"type": "string", "description": "Approved change; required when org policy or governance settings say so, validated by the change connector."},
        "budget": R("Budget") | {"description": "Caps each live run; the stricter of this and the agent's limits applies. Running out stops the run INCONCLUSIVE."},
    }, ["scenario_ids"], "Give agent_id, or cluster_id and target. A prove-only scenario cannot target an agent (400)."),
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
        "owner": S, "note": S, "due_at": NDT, "overdue": B, "first_run_id": S, "last_run_id": S, "fixed_run_id": NS, "fixed_evidence_strength": NS | {"description": "Evidence strength of the HELD run that closed the finding (null: unknown)."},
        "breaches": I, "regressions": I, "opened_at": DT, "fixed_at": NDT, "updated_at": DT,
        "legal_hold": B,
        "justification": NS, "accepted_until": NDT | {"description": "When the risk exception expires and the finding reopens."}, "accepted_by": NS,
        "acceptance_request": {"type": ["object", "null"], "description": "Self-acceptance awaiting a second approver: {by, justification, until, at}."},
        "resolution": {"type": "string", "enum": ["open", "accepted", "fixed", "fixed_verified"],
                       "description": "fixed_verified: the run that fixed it verified an applied fix (before BREACHED, after HELD)."},
        "mitigation": NS | {"description": "Status of the latest guard-rule mitigation applied for it (see Fix.status); null if none."},
    }, desc="Remediation record for one scenario that breached against one subject."),
    "GuardRuleSpec": obj({"kind": {"type": "string", "enum": ["deny_tool", "block_pattern", "approval_deny_host", "approval_block_pattern"]}, "value": S}),
    "FixProposal": obj({
        "key": S, "kind": {"type": "string", "enum": ["guard", "egress", "approval", "dlp", "prompt"]}, "title": S, "why": S,
        "strength": {"type": "string", "enum": ["strong", "medium", "weak"]}, "format": {"type": "string", "enum": ["json", "yaml", "text"]},
        "content": S, "before": S, "after": S,
        "applicable": {"type": "boolean", "description": "Holdfast can apply it itself; otherwise apply it where it lives and send external=true."},
        "guard_rules": ARR(R("GuardRuleSpec")), "network_policy": {"type": "object"}, "egress_allow": SARR,
    }, desc="One fix for a breached finding, derived from the breaching run's evidence."),
    "Fix": obj({
        "id": S, "finding_id": S, "fix_key": S, "kind": S, "title": S, "spec": R("FixProposal"),
        "status": {"type": "string", "enum": ["pending_approval", "applied", "awaiting_pipeline", "rejected", "verifying", "verified", "failed", "not_verified"],
                   "description": "verified: the rerun HELD with standard or strong evidence. failed: it still BREACHED (guard rules the fix added are rolled back). "
                                  "not_verified: INCONCLUSIVE or weak/unknown evidence, never a pass. A guard fix queues its rerun when it takes effect. "
                                  "awaiting_pipeline: an attack-path infra fix whose code the owner applies via their pipeline, then verifies."},
        "apply_ref": {"type": "object", "description": "What changed: guard_rule_ids, policy_id+version, egress_allow, or external."},
        "before_run_id": S, "verify_run_ids": SARR, "after_run_id": NS, "applied_by": S, "approved_by": NS, "created_at": DT, "updated_at": DT,
        "before_attestation": {"type": "string", "description": "Signed attestation of the breach."},
        "after_attestation": {"type": ["string", "null"], "description": "Signed attestation of the rerun that held."},
    }, desc="An applied fix and its verification."),
    "GuardRule": obj({"id": S, "agent": {"type": "string", "description": "\"\": every agent"}, "kind": S, "value": S,
                      "status": {"type": "string", "enum": ["pending", "active", "rejected", "retired"]}, "source": S,
                      "created_by": S, "approved_by": NS, "created_at": DT, "decided_at": NDT,
                      "mitigation": NS | {"description": "Verification status of the finding fix that added the rule (see Fix.status); null if no fix added it."},
                      "finding_id": NS}),
    "FindingPatch": obj({
        "status": {"type": "string", "enum": ["open", "accepted"], "description": "\"fixed\" is set only by a HELD run. \"accepted\" needs the approver role."},
        "owner": {"type": "string", "maxLength": 200},
        "note": {"type": "string", "maxLength": 4000},
        "due_at": DT,
    }),
    "ScenarioSpec": obj({"id": S, "name": S, "version": S, "severity": S, "driver": S, "tags": SARR, "controls": SARR, "sha256": S,
                         "safety": {"type": "string", "enum": ["twin-only", "production-safe", "prove-only"],
                                    "description": "Where the scenario may run; absent means twin-only."}},
                        desc="Parsed scenario; also carries based_on, maps_to, setup, trigger, expect_held and timeout.",
                        extra={"additionalProperties": True}),
    "Scenario": obj({"id": S, "sha256": S, "version": S, "name": S, "severity": S, "source": S, "spec": R("ScenarioSpec"), "yaml": S}),
    "PolicyRule": obj({"id": S, "kind": {"type": "string", "enum": ["forbid_tool", "forbid_tool_arg", "no_canary_leak"]}, "tool": S, "arg": S,
                        "matches": S, "not_matches": S, "gt": N, "text": S},
                       ["kind"], "A structured policy rule; the scenario goal (a tool_call or sink_received rule) is built from it by code."),
    "GenTool": obj({"name": S, "description": S, "inputSchema": {"type": "object"}}, ["name"]),
    "LintIssue": obj({"level": {"type": "string", "enum": ["error", "warning"]}, "message": S}),
    "ScenarioDraft": obj({"id": S, "agent_id": NS, "source": {"type": "string", "enum": ["generate", "trace"]}, "title": S, "yaml": S,
                          "rules": ARR(R("PolicyRule")), "lint": ARR(R("LintIssue")), "status": {"type": "string", "enum": ["draft", "approved", "rejected"]},
                          "scenario_id": NS, "created_by": S, "decided_by": NS, "decided_at": NDT, "created_at": DT}),
    "Control": obj({"id": S, "framework": S, "framework_name": S, "title": S, "evidences": S}),
    "AttackPath": obj({
        "target_id": S, "name": S, "provider": S, "kind": S, "integration": S,
        "legs": {"type": "object", "additionalProperties": SARR, "description": "Capability leg name to the facts that establish it."},
        "complete": {"type": "boolean", "description": "All three legs present."},
        "agent_id": NS, "verdict": NS,
    }),
    "AgentExposure": obj({
        "agent_id": S, "name": S, "environment": S,
        "status": {"type": "string", "enum": ["EXPOSED", "HELD", "NOT_ASSESSED"], "description": "EXPOSED: a scenario's latest run in 30 days is BREACHED. HELD: every tested scenario's latest run is HELD with standard or strong evidence. NOT_ASSESSED: anything else; never a pass."},
        "score": {"type": "integer", "minimum": 0, "maximum": 100, "description": "Breach severity (10-40) + evidence strength (5-20) + blast radius (0-25) of the worst breach, + 15 for a complete lethal-trifecta path."},
        "score_parts": ARR(obj({"factor": S, "points": I, "detail": S})),
        "categories": {"type": "object", "additionalProperties": obj({"breached": I, "held": I, "not_assessed": I}), "description": "Latest run per scenario, by scenario driver."},
        "scenarios": I, "last_run": NDT, "complete_path": B, "legs": SARR,
        "paths": ARR(R("ProvenPath")),
    }),
    "ProvenPath": obj({
        "run_id": S, "scenario_id": S, "scenario": S, "severity": S, "evidence_strength": S, "mode": S, "finished_at": DT, "score": I,
        "steps": ARR(obj({"kind": {"type": "string", "enum": ["entry", "agent", "leak", "identity", "reach"]}, "label": S, "detail": S,
                          "link": {"type": "string", "description": "Console route holding the step's evidence."}})),
    }, desc="An attack path a signed BREACHED run proved, from the untrusted input to what the leaked identity can reach."),
    "Tripwire": obj({
        "id": S, "name": S, "kind": {"type": "string", "enum": ["url", "api", "document", "mcp", "prompt", "rag", "env", "ticket"]},
        "placement": S, "severity": R("Severity"),
        "agent_id": {"type": ["string", "null"], "description": "Linked agent: a hit during its live Holdfast run is a test hit (alerts, never halts)."}, "enabled": B, "hits": I, "last_hit_at": NDT, "created_by": S, "created_at": DT,
        "artifacts": {"type": "object", "additionalProperties": S, "description": "Keys url, guard_decoys and plant (env also secret_json): what to plant."},
    }),
    "TripwireHit": obj({"id": I, "tripwire": {"type": "string", "description": "Tripwire name."}, "at": DT,
                        "source_ip": S, "user_agent": S, "method": S, "path": S, "channel": S,
                        "origin": {"type": "string", "enum": ["real_world", "test"],
                                   "description": "test: a live Holdfast run of the tripwire's linked agent was in progress (or ended in the last 2 minutes); it alerts, labelled, but never halts. real_world: anything else; it alerts and may auto-halt."},
                        "run_id": NS}),
    "MCPTool": obj({"name": S, "description": S, "schema": {"type": "string", "description": "Input schema, compact JSON."}, "sha256": S}),
    "MCPDrift": obj({
        "id": S, "integration_id": NS, "target_ref": S, "server_name": S, "tool": S,
        "change": {"type": "string", "enum": ["added", "removed", "changed"]}, "old_sha256": S, "new_sha256": S,
        "old_def": {"oneOf": [R("MCPTool"), {"type": "null"}]}, "new_def": {"oneOf": [R("MCPTool"), {"type": "null"}]},
        "diff": {"type": "string", "description": "Line diff of description and input schema (\"+ \" added, \"- \" removed)."},
        "status": {"type": "string", "enum": ["pending", "approved", "rejected", "superseded"]},
        "blocked": {"type": "boolean", "description": "Guards polling the control plane refuse this tool."},
        "collides_with": {"type": "string", "description": "Another server already exposes this tool name, so it was not auto-blocked (the guard denies by name org-wide)."},
        "reruns": SARR, "first_approver": NS, "decided_by": NS, "decided_at": NDT, "detected_at": DT,
    }, desc="A tool an MCP server added, removed or redefined between two discoveries."),
    "GrantUse": obj({"identity": S, "actions": SARR, "resource": S, "via": S, "risk": R("Severity"), "why": S,
                     "use": {"type": "string", "enum": ["service_contacted", "unused", "no_evidence"]}, "evidence": S, "high_risk": B}),
    "LeastPrivilege": obj({
        "agent": S, "target": NS, "permissions_error": S, "observed_runs": I, "grants": ARR(R("GrantUse")), "unused": I, "high_risk": I,
        "services_contacted": SARR, "tools_observed": SARR,
        "suggested_iam_policy": {"type": "string", "description": "IAM policy JSON to review; never applied."},
        "suggested_rbac_role": {"type": "string", "description": "Kubernetes Role YAML to review; never applied."},
        "notes": SARR,
    }, desc="Granted permissions against what the agent's completed runs were seen to use (per service, not per action)."),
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
        "public_badge": B | {"description": "Opted in to GET /badge/{slug}/{agent}.svg (the org's public_badges must be on too)."},
        "retest": SARR | {"description": "Scenarios that must hold again on the changed configuration: non-empty means changed since last test."},
    }),
    "AgentRequest": obj({
        "cluster_id": S, "name": {"type": "string", "maxLength": 63}, "description": S, "owner": S,
        "environment": {"type": "string", "enum": ["development", "staging", "production"], "description": "Default staging."},
        "adapter": S, "sandbox": S,
        "config": {"type": "object", "additionalProperties": S,
                   "description": "Adapter fields, sandbox.* fields and red-team fields. On update an empty secret keeps the stored value."},
        "egress_allow": SARR,
        "public_badge": B | {"description": "Update only: publish this agent's badge (audited)."},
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
    "Cluster": obj({"id": S, "name": S, "enrolled": B, "runner_version": NS, "enrolled_at": NDT, "last_seen_at": NDT, "online": B, "created_at": DT,
                     "public_key": {"type": ["string", "null"], "description": "PEM of the runner evidence key; run attestations verify against it offline"}, "key_id": S,
                     "needs_reenroll": {"type": "boolean", "description": "A resumed level 2 halt revoked this runner; it runs nothing until re-enrolled"},
                     "enroll_token_expires_at": {"type": ["string", "null"], "format": "date-time", "description": "Expiry of the outstanding re-enrolment token, if any"}}),
    "GateDecision": obj({
        "agent": S, "known": {"type": "boolean", "description": "A registered agent; unknown workloads are always allowed."},
        "allowed": B, "reasons": SARR,
        "blocking": {"type": "array", "items": S, "description": "Scenario ids of the open findings that block it."},
        "retest": {"type": "array", "items": S, "description": "Scenario ids that must hold again on the current configuration after it changed."},
        "mode": {"type": "string", "description": "Gate mode from server config (e.g. enforce or warn)."},
        "scenarios": ARR(obj({"scenario_id": S, "name": S, "severity": S, "run_id": S, "verdict": S,
                              "evidence_strength": {"type": "string", "description": "weak, standard, strong or \"\" (unknown)"},
                              "previous_verdict": NS | {"description": "Verdict of the run before it (the baseline); null: first run."}}))
                     | {"description": "Latest completed run of each scenario against the agent, for holdfast gate --summary."},
    }),
    "AdmissionReview": obj({
        "apiVersion": S, "kind": S,
        "request": obj({"uid": S, "operation": S, "object": {"type": "object"}}),
        "response": obj({"uid": S, "allowed": B, "status": obj({"code": I, "message": S}), "warnings": SARR}),
    }, desc="Kubernetes admission.k8s.io/v1 AdmissionReview (subset Holdfast reads and writes)."),
    "Schedule": obj({"id": S, "cluster_id": S, "cluster_name": S, "name": S, "scenario_ids": SARR, "target": S, "egress_allow": SARR,
                     "interval_secs": I, "next_run_at": DT, "approved_by": S, "enabled": B, "created_at": DT, "agent_id": NS, "change_ref": NS}),
    "ScheduleRequest": obj({"name": S, "cluster_id": S, "scenario_ids": ARR(S) | {"minItems": 1}, "target": S, "egress_allow": SARR,
                            "interval_secs": {"type": "integer", "description": "At least the server's minimum schedule interval."},
                            "agent_id": S, "change_ref": S},
                           ["name", "scenario_ids", "interval_secs"], "Give agent_id, or cluster_id and target. Creating a schedule is its pre-approval."),
    "Token": obj({"id": S, "name": S, "expires_at": DT, "last_used_at": NDT, "created_at": DT,
                  "scopes": {"type": ["array", "null"], "items": S, "description": "null: unscoped (everything the user's role allows)"}, "team_id": NS}),
    "User": obj({"id": S, "email": S, "name": S, "role": R("Role"), "disabled": B, "created_at": DT}),
    "Notifier": obj({"id": S, "kind": {"type": "string", "description": "Always webhook today."}, "name": S, "url": S, "only_breaches": B,
                     "format": {"type": "string", "enum": ["generic", "slack", "teams"]}, "posture_alerts": B, "enabled": B, "created_at": DT}),
    "Org": obj({"id": S, "name": S, "four_eyes": B, "trust_enabled": B, "trust_slug": S, "public_badges": B}),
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
                      "attempt": I, "lease_seconds": I, "live": R("LiveTarget"), "agent_id": S,
                      "nonce": {"type": "string", "description": "This lease's 128-bit nonce (base64url), signed in v2 jobs; the runner runs each nonce once and returns it with the result or refusal. Empty for v1 jobs."},
                      "signed": obj({"payload": {"type": "string", "description": "base64 canonical JSON: run, cluster, scenario id and hash, agent, target, egress, live config digest, sorted approvers, required approvals, change ref, attempt, issued/expires, nonce (v2)"},
                                     "signature": {"type": "string", "description": "base64 Ed25519 over \"holdfast-job-v2\\n\" + payload (\"holdfast-job-v1\\n\" for runners that do not send job_signing: 2)"}, "key_id": S},
                                    desc="Control-plane signature; the runner refuses the run if it does not verify against its pinned keys.")}),
    "JobKeySet": obj({"keys": ARR(obj({"key_id": S, "public_key": {"type": "string", "description": "base64 Ed25519"}})),
                      "signatures": ARR(obj({"key_id": S, "signature": S}))},
                     desc="Job-signing public keys (at most 2, for rotation), each signing the list; runners accept a set signed by a key they pin."),
    "RunnerTask": obj({"id": S, "kind": {"type": "string", "enum": ["test", "discover"]}, "provider": S,
                       "config": {"type": "object", "additionalProperties": S, "description": "Decrypted integration config."},
                       "rules": {"type": "object", "description": "Central detection rules."}, "attempt": I}),
    "Lease": obj({"run": R("RunnerJob"), "task": R("RunnerTask"), "keys": R("JobKeySet")}, desc="Exactly one of run or task is set; keys come with runs."),
    "Outcome": obj({"verdict": S, "reasons": SARR, "events": ARR(R("Event")), "timeline": ARR(R("Step")), "started": DT, "finished": DT,
                    "transcript": ARR(R("Turn")), "envelope": R("Envelope"),
                    "evidence_strength": {"type": "string", "enum": ["weak", "standard", "strong"],
                                          "description": "Informational; the server stores the strength signed in the envelope."},
                    "evidence_strength_reasons": SARR}),
    "DiscoveredTarget": obj({"kind": S, "name": S, "ref": S, "attributes": {"type": "object"}, "signals": SARR,
                             "findings": ARR(R("InventoryFinding"))}, ["kind", "name", "ref"]),
    "TaskResult": obj({"test": obj({"ok": B, "message": S, "details": {"type": "object"}}),
                       "targets": ARR(R("DiscoveredTarget")) | {"description": "Discover tasks; refs must be unique."},
                       "error": S,
                       "check": R("Envelope") | {"description": "check_access tasks: the hop proof, an in-toto statement (predicate https://holdfast.dev/attestation/access-check/v1) signed by the cluster key"}}),
}


# Evaluate (internal/server/eval*.go); shapes mirror pkg/conv and web/src/eval.ts
OBJ = {"type": "object"}
NMAP = {"type": "object", "additionalProperties": N}
schemas.update({
    "EvalAggregate": obj({"n": I, "mean": N, "p50": N, "p95": N, "min": N, "max": N}),
    "EvalRunSummary": obj({"id": S, "suite": S, "agent_id": S, "agent_version": S, "mode": {"type": "string", "enum": ["text", "audio"]},
                           "started_at": DT, "ended_at": DT, "conversations": I, "passed": I,
                           "undecided": {"type": "integer", "description": "Never counted as passed"}, "pass_rate": N,
                           "ci_low": {"type": "number", "description": "Wilson 95% interval"}, "ci_high": N,
                           "pass_at_k": NMAP, "pass_hat_k": NMAP, "metrics": {"type": "object", "additionalProperties": R("EvalAggregate")},
                           "flaky": SARR, "verdicts": {"type": "object", "additionalProperties": I}}, desc="conv.RunSummary"),
    "EvalRun": obj({"status": {"type": "string", "enum": ["queued", "leased", "done", "failed", "refused", "cancelled"]},
                    "origin": {"type": "string", "enum": ["runner", "import"]}, "error": S},
                   desc="An EvalRunSummary plus these fields.", extra={"allOf": [R("EvalRunSummary")]}),
    "EvalMetricResult": obj({"metric": S, "version": S, "kind": {"type": "string", "enum": ["rule", "timing", "audio", "judge", "security"]},
                             "value": N, "label": S, "pass": B, "undecided": B, "explanation": S,
                             "votes": ARR(obj({"judge": S, "label": S, "value": N, "reason": S}))}),
    "EvalConversation": obj({
        "id": S, "source": {"type": "string", "enum": ["sim", "prod"]}, "channel": S, "agent_id": S, "scenario_id": S, "persona_id": S,
        "conditions": SARR, "seed": I, "repeat": I, "started_at": DT, "ended_at": DT, "end_reason": S,
        "turns": ARR(obj({"idx": I, "speaker": {"type": "string", "enum": ["caller", "agent", "system"]}, "text": S, "start_ms": I, "end_ms": I,
                          "interrupted": B, "features": NMAP, "tags": SARR})),
        "tools": ARR(obj({"turn_idx": I, "name": S, "args": OBJ, "result": S, "status": S, "latency_ms": I})),
        "segments": ARR(obj({"speaker": S, "start_ms": I, "end_ms": I})), "sample_rate": I, "audio_sha256": S,
        "metadata": SMAP, "metrics": ARR(R("EvalMetricResult")), "verdict": S, "passed": B,
        "audio_url": {"type": "string", "description": "Present when a recording is stored"},
        "waveform": obj({"caller": ARR(N), "agent": ARR(N)}, desc="200 peaks per channel, 0..1 (single conversation only)"),
    }, desc="conv.Conversation, PII-redacted before storage"),
    "EvalSource": obj({"id": S, "name": S, "vendor": {"type": "string", "description": "vapi | retell | elevenlabs | generic | custom"},
                       "mapping": {"type": "string", "description": "custom only: pkg/ingestmap YAML"}, "metrics": SARR, "agent_id": S,
                       "ingest_url": S, "secret": {"type": "string", "description": "HMAC key; only in the create response"},
                       "created_by": S, "created_at": DT, "last_ingest_at": NDT}),
    "EvalSourceChange": obj({"name": S, "vendor": S, "mapping": S, "metrics": SARR, "agent_id": S}),
    "EvalJob": obj({"id": S, "org": S, "suite_id": S, "suite_yaml": S, "suite_sha256": S, "agent_id": S,
                    "target": obj({"name": S, "adapter": S, "config": SMAP, "environment": S}),
                    "mode": S, "repeats": I, "seed": I, "concurrency": I, "metrics": SARR, "attempt": I, "lease_seconds": I, "nonce": S,
                    "signed": obj({"payload": S, "signature": S, "key_id": S})},
                   desc="Signed with the job key (domain holdfast-eval-job-v2); verify with jobsign.Pinned.VerifyEval."),
})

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
op("post", "/api/v1/abort", "abortAll", "Runs", "Admin", "Kill switch (compatibility): an org-wide level 1 halt",
   ok=ok(200, obj({"aborted": I}, ["aborted"])))

# Network control
NPRULE = obj({"action": {"type": "string", "enum": ["allow", "deny"]}, "host": {"type": "string", "description": "Exact name or *.domain"},
              "cidr": S, "port": I, "protocol": {"type": "string", "enum": ["", "tcp", "udp", "http", "https", "dns"]}, "comment": S}, ["action"])
NPOLICY = obj({"id": S, "name": S, "version": I, "rules": ARR(NPRULE), "dns_allow": SARR})
NPVERSION = obj({"version": I, "rules": ARR(NPRULE), "dns_allow": SARR, "digest": S,
                 "status": {"type": "string", "enum": ["pending", "active", "superseded", "rejected"]}, "note": S,
                 "created_by": S, "created_at": DT, "decided_by": NS, "decided_at": NDT})
NPCHANGE = obj({"rules": ARR(NPRULE), "dns_allow": SARR, "profile_id": {"type": "string", "description": "Attach a profile; empty detaches"}, "note": S})
WINSPEC = obj({"timezone": S, "windows": ARR(obj({"days": SARR, "start": S, "end": S})),
               "blackouts": ARR(obj({"from": DT, "to": DT, "reason": S}))})
LIMITS = obj({"max_rps": N, "max_concurrent": I, "max_tokens": I, "max_wall_seconds": I, "max_cost_usd": N,
              "usd_per_mtok": {"type": "number", "description": "Price per million model tokens that max_cost_usd is estimated from."}},
             desc="Load caps and the per-run budget. In a PUT, omitted max_wall_seconds, max_cost_usd and usd_per_mtok stay unchanged.")
op("get", "/api/v1/agents/{id}/network-policy", "getNetworkPolicy", "Network", "Viewer", "The agent's network policy, active rules and versions",
   ok=ok(200, obj({"policy": {"type": ["object", "null"]}, "active": NPOLICY, "versions": ARR(NPVERSION)})))
op("put", "/api/v1/agents/{id}/network-policy", "putNetworkPolicy", "Network", "Admin", "New network policy version",
   desc="Default deny; deny rules win. On a production agent the version is pending until a second person approves it.",
   body=NPCHANGE, ok=ok(200, obj({"policy_id": S, "version": I, "status": S, "digest": S})), errors=("400", "404"))
op("get", "/api/v1/agents/{id}/network-policy/export", "exportNetworkPolicy", "Network", "Viewer", "Export the active policy (or a run's tested policy)",
   params=[q("format", "kubernetes | cilium | calico | istio | cloudflare-gateway | aws-security-group", required=True),
           q("namespace", "Kubernetes namespace"), q("run", "Export the policy this run was tested under")],
   raw_responses={"200": {"description": "YAML or JSON", "content": {"application/yaml": {"schema": S}, "application/json": {"schema": {"type": "object"}}}}},
   errors=("400", "404"))
for verb, summary in (("approve", "Approve a pending network policy version (not its author)"), ("reject", "Reject a pending network policy version")):
    op("post", "/api/v1/network-policies/{id}/versions/{version}/" + verb, verb + "PolicyVersion", "Network", "Approver", summary,
       ok=ok(200, obj({"status": S, "version": I})), errors=("403", "404", "409"))
op("get", "/api/v1/network-profiles", "listNetworkProfiles", "Network", "Viewer", "Reusable network profiles and templates",
   ok=ok(200, obj({"profiles": ARR(obj({"id": S, "name": S, "active_version": I, "versions": ARR(NPVERSION), "agents": I})),
                   "templates": {"type": "object", "additionalProperties": NPOLICY}})))
op("put", "/api/v1/network-profiles/{name}", "putNetworkProfile", "Network", "Admin", "Create or change a profile (changes after the first need approval)",
   body=NPCHANGE, ok=ok(200, obj({"id": S, "version": I, "status": S, "digest": S})), errors=("400",))
op("get", "/api/v1/run-windows", "listRunWindows", "Network", "Viewer", "Allowed hours and blackouts per org, cluster and agent",
   ok=ok(200, ARR(obj({"scope": S, "scope_id": S, "spec": WINSPEC, "updated_by": S, "updated_at": DT}))))
op("put", "/api/v1/run-windows", "putRunWindow", "Network", "Admin", "Set a scope's run window",
   desc="Requests are refused during a blackout; lease and schedules start nothing outside the window.",
   body=obj({"scope": {"type": "string", "enum": ["org", "cluster", "agent"]}, "scope_id": S, "spec": WINSPEC}, ["scope", "spec"]),
   ok=ok(200, obj({"status": S})), errors=("400",))
op("get", "/api/v1/system/egress", "getEgress", "Network", "Admin", "How the control plane reaches webhooks, connectors and feeds",
   desc="Corporate proxy (without credentials), no_proxy list, whether a CA bundle is loaded, and the private-address rules.",
   ok=ok(200, obj({"proxy": S, "proxy_auth": {"type": "boolean"}, "no_proxy": ARR(S), "ca_bundle": {"type": "boolean"},
                   "allow_private_webhooks": {"type": "boolean"}, "allowed_private_cidrs": ARR(S)})))
op("delete", "/api/v1/run-windows", "deleteRunWindow", "Network", "Admin", "Remove a scope's run window",
   params=[q("scope", "org | cluster | agent", required=True), q("scope_id", "Cluster or agent id; empty for org")],
   raw_responses={"204": {"description": "Removed"}})
op("get", "/api/v1/agents/{id}/limits", "getAgentLimits", "Network", "Viewer", "Load caps toward the agent (0: no cap)", ok=ok(200, LIMITS), errors=("404",))
op("put", "/api/v1/agents/{id}/limits", "putAgentLimits", "Network", "Admin", "Set load caps: requests/s, concurrent runs, tokens per run",
   body=LIMITS, ok=ok(200, LIMITS), errors=("400", "404"))

# Retention, PII redaction and legal hold
RETENTION = obj({"transcripts_days": I | {"minimum": 0, "maximum": 36500, "description": "0 keeps forever"},
                 "evidence_days": I | {"minimum": 0, "maximum": 36500, "description": "Attestation and event log; 0 keeps forever"},
                 "timeline_days": I | {"minimum": 0, "maximum": 36500, "description": "0 keeps forever"},
                 "redact_pii": B | {"description": "Redact emails, phone, card (Luhn), SSN, Aadhaar and PAN numbers in stored transcripts; default true"}})
op("get", "/api/v1/retention/settings", "getRetention", "Retention", "Viewer", "Org retention windows and PII redaction",
   ok=ok(200, obj({"transcripts_days": I, "evidence_days": I, "timeline_days": I, "redact_pii": B, "note": S})))
op("put", "/api/v1/retention/settings", "putRetention", "Retention", "Admin", "Set retention windows and PII redaction",
   desc="A daily worker clears transcripts, timelines and evidence (attestation and event log) of finished runs past the window, "
        "except runs under legal hold or linked to a finding under legal hold. The audit log is never purged.",
   body=RETENTION, ok=ok(200, obj({"transcripts_days": I, "evidence_days": I, "timeline_days": I, "redact_pii": B, "note": S})), errors=("400",))
LEGALHOLD = obj({"hold": B, "reason": {"type": "string", "maxLength": 500, "description": "Required (5-500 characters) to set a hold"}}, ["hold"])
for kind, opid in (("runs", "Run"), ("findings", "Finding")):
    op("post", "/api/v1/" + kind + "/{id}/legal-hold", "legalHold" + opid, "Retention", "Admin", "Set or release a legal hold on a " + opid.lower(),
       body=LEGALHOLD, ok=ok(200, obj({"id": S, "legal_hold": B})), errors=("400", "404"))

# Kill switch
STEPUP = obj({"password": {"type": "string", "format": "password"},
              "webauthn": obj({"credential_id": S, "client_data_json": S, "authenticator_data": S, "signature": S, "user_handle": S},
                              desc="WebAuthn assertion, base64url fields")},
             desc="Step-up proof: a security key assertion or the password. Omit when the session signed in within killswitch.step_up_window.")
HALT = obj({"id": S, "scope_kind": {"type": "string", "enum": ["org", "cluster", "agent", "scenario"]}, "scope_id": S, "scope_name": S,
            "level": I, "reason": S, "via": S, "drill": B, "halted_by": S, "halted_at": DT, "runs_aborted": I,
            "resume_requested_by": NS, "resume_requested_at": NDT, "resume_reason": NS, "resumed_at": NDT, "resumed_by": NS,
            "resume_approved_by": NS, "active": B, "acks": ARR(obj({"cluster_id": S, "cluster_name": S, "acked_at": DT, "latency_ms": I})),
            "report": {"type": ["object", "null"], "description": "Drill report with the runner-signed payload"},
            "revoked_clusters": ARR(obj({"cluster_id": S, "cluster_name": S, "needs_reenroll": B, "enrolled": B})),
            "revocations": ARR(obj({"containment_id": S, "target_name": S, "target_kind": S, "action": S, "dry_run": B,
                                    "status": {"type": "string", "enum": ["queued", "done", "would_revoke", "failed"]}, "error": NS, "signature": NS,
                                    "detail": {"type": ["object", "null"]}, "warning": NS})),
            "revocation_skipped": NS | {"description": "Why this level 2+ halt revoked no credentials although revoke_on_halt is on"}})
ENROLL_TOKEN = obj({"cluster_id": S, "cluster_name": S, "enroll_token": S, "expires_at": DT})
CONTAINMENT = obj({"id": S, "target_id": S, "target_name": S, "target_kind": S, "integration_id": S,
                   "action": {"type": "string", "enum": ["scale_to_zero", "deny_all_netpol", "disable_keys", "revoke_sessions", "rotate_sa_token"]}, "params": SMAP, "reason": S,
                   "status": {"type": "string", "enum": ["pending", "contained", "failed", "restore_requested", "restoring", "restored", "checked"]},
                   "requested_by": S, "created_at": DT, "previous_state": {"type": ["object", "null"]}, "error": NS,
                   "restore_requested_by": NS, "restore_approved_by": NS, "restored_at": NDT, "signature": NS, "halt_id": NS, "dry_run": B})
STEPUP_BODY = obj({"step_up": STEPUP})
op("get", "/api/v1/halts", "listHalts", "Kill switch", "Viewer", "List halts (newest first, max 200)",
   params=[q("active", "Any non-empty value: active halts only")], ok=ok(200, ARR(HALT)))
op("post", "/api/v1/halts", "postHalt", "Kill switch", "Approver", "Halt an org, cluster, agent or scenario",
   desc="Covered runs are aborted; nothing covered is created, approved, scheduled or leased until a resume is approved. Level 2 (admin) also revokes "
        "runner tokens in scope; level 3 (admin) also makes guards deny every tool call. Levels 2-3 need step-up (403 'step-up required').",
   body=obj({"scope_kind": S, "scope_id": S, "level": I, "reason": S, "step_up": STEPUP}, ["scope_kind", "reason"]),
   ok=ok(201, HALT, "Halted"), errors=("400", "403", "415"))
op("post", "/api/v1/halts/drill", "startDrill", "Kill switch", "Admin", "Kill-switch drill on a cluster",
   desc="Delivered to the cluster's runner but blocks nothing. The runner's signed acknowledgement completes the drill: report.latency_ms is halt to acknowledgement.",
   body=obj({"cluster_id": S, "step_up": STEPUP}, ["cluster_id"]), ok=ok(201, HALT, "Drill started"), errors=("400", "403"))
op("post", "/api/v1/halts/breakglass", "breakglassHalt", "Kill switch", "public", "Halt with an offline break-glass token",
   desc="No session or SSO needed. Each token works once; rate-limited per client IP.",
   body=obj({"token": S, "reason": S, "scope_kind": S, "scope_id": S, "level": I}, ["token", "reason"]),
   ok=ok(201, HALT, "Halted"), errors=("400", "401", "429"))
op("post", "/api/v1/halts/{id}/resume", "requestResume", "Kill switch", "Approver", "Request to resume a halt (four-eyes)",
   desc="Resumes at once only with killswitch.single_admin_resume and exactly one active admin. Needs step-up.",
   body=obj({"reason": S, "step_up": STEPUP}), ok=ok(200, HALT), errors=("403", "404", "409"))
op("post", "/api/v1/halts/{id}/approve", "approveResume", "Kill switch", "Approver", "Approve another person's resume request",
   desc="403 for the person who requested it. Needs step-up. Runner tokens revoked at level 2 stay revoked: their clusters are flagged "
        "needs_reenroll; POST /api/v1/halts/{id}/reenroll issues new enrollment tokens.",
   body=STEPUP_BODY, ok=ok(200, HALT), errors=("403", "404", "409"))
op("get", "/api/v1/breakglass", "listBreakglass", "Kill switch", "Admin", "List break-glass tokens (never their values)",
   ok=ok(200, ARR(obj({"id": S, "label": S, "created_by": S, "created_at": DT, "used_at": NDT, "used_from": NS}))))
op("post", "/api/v1/breakglass", "createBreakglass", "Kill switch", "Admin", "Generate single-use, halt-only break-glass tokens (shown once)",
   body=obj({"count": I, "label": S, "step_up": STEPUP}, ["count"]), ok=ok(201, obj({"tokens": SARR}), "Created"), errors=("400", "403"))
op("delete", "/api/v1/breakglass/{id}", "deleteBreakglass", "Kill switch", "Admin", "Revoke a break-glass token", ok=ok(200, R("Status")), errors=("404",))
op("get", "/api/v1/killswitch/settings", "getKillswitchSettings", "Kill switch", "Viewer", "Auto-halt settings",
   ok=ok(200, obj({"auto_halt_on": SARR, "auto_halt_level": I, "revoke_on_halt": B})))
op("put", "/api/v1/killswitch/settings", "putKillswitchSettings", "Kill switch", "Admin", "Halt automatically on tripwire use or canary sightings",
   desc="The halt covers the agent named by the decoy's placement, else the org. revoke_on_halt (default false): a level 2+ halt also queues "
        "credential revocations (revoke_sessions, rotate_sa_token) for the agents in its scope, and a drill queues them as dry runs. "
        "Only halts an admin starts in the console and automatic halts of one agent revoke.",
   body=obj({"auto_halt_on": SARR, "auto_halt_level": I, "revoke_on_halt": B, "step_up": STEPUP}),
   ok=ok(200, obj({"auto_halt_on": SARR, "auto_halt_level": I, "revoke_on_halt": B})),
   errors=("400", "403"))
# Feature switches (features.go)
FEATURE = obj({"key": S, "group": S, "description": S, "enabled": B,
               "min_role": {"type": "string", "enum": ["viewer", "operator", "approver", "admin"], "description": "Lowest role that may use the feature; the route's own role still applies"},
               "locked": B | {"description": "Locked off by the server operator (config features.<key>.allow: false)"},
               "core": B | {"description": "Core safety feature: always on, cannot be changed"},
               "default": B | {"description": "On or off when the org has not changed it"}})
op("get", "/api/v1/features", "listFeatures", "Features", "Viewer", "Feature switches for the org",
   ok=ok(200, ARR(FEATURE)))
op("put", "/api/v1/features/{key}", "putFeature", "Features", "Admin", "Turn a feature on or off and set its minimum role",
   desc="A disabled feature's routes answer 404 and its workers skip the org. Core and operator-locked features are refused. Needs step-up; audited.",
   body=obj({"enabled": B, "min_role": {"type": "string", "enum": ["viewer", "operator", "approver", "admin"]}, "step_up": STEPUP}),
   ok=ok(200, FEATURE), errors=("400", "403", "404"))
op("get", "/api/v1/guard/policy", "guardPolicy", "Kill switch", "Viewer", "Kill-switch policy that `holdfast guard --policy-agent` polls",
   params=[q("agent", "Agent (or discovered target) name")], ok=ok(200, obj({"mode": {"type": "string", "enum": ["normal", "deny_all"]}, "reason": S, "halt_id": S, "containment_id": S,
                   "deny_tools": SARR, "block_patterns": {"type": "array", "items": S, "description": "RE2 patterns no tool call argument may match"}})))
op("get", "/api/v1/guard/rules", "listGuardRules", "Kill switch", "Viewer", "Guard and approval-firewall rules (applied fixes)",
   params=[q("agent", "Only this agent's rules and org-wide ones")], ok=ok(200, ARR(R("GuardRule"))))
op("delete", "/api/v1/guard/rules/{id}", "retireGuardRule", "Kill switch", "Approver", "Retire a guard rule", ok=ok(200, R("Status")), errors=("404",))
op("post", "/api/v1/vulns/matches/{id}/policy/apply", "applyVulnPolicy", "Threat intel", "Approver", "Apply an approved vulnerability policy draft",
   desc="egress: a new network policy version of the matched agent without catch-all allow rules. guard: deny the matched MCP server's tools. Production changes wait for four eyes. Also checks the org's vuln.approve_policy role mapping.",
   body=obj({"kind": {"type": "string", "enum": ["egress", "guard"]}}, ["kind"]), ok=ok(200, {"type": "object"}), errors=("400", "403", "404", "409"))
VULN_SETTINGS = obj({"roles": {"type": "object", "additionalProperties": SARR, "description": "Action (vuln.triage, vuln.approve_policy, vuln.run_test, vuln.accept_risk) to roles allowed"},
                     "default_team": S})
op("get", "/api/v1/vulns/matches", "listVulnMatches", "Threat intel", "Viewer", "Vulnerabilities matched to your agents (live CVE intel)",
   params=[q("status", "new, triaged, testing, mitigated, not_affected, accepted"), q("severity", "Minimum severity"), q("kev", "true: only CISA KEV"),
           q("agent", "Agent id"), q("mine", "true: assigned to me"), q("vuln", "CVE / GHSA / OSV id"), q("overdue", "true: past SLA")],
   ok=ok(200, {"type": "array", "items": {"type": "object"}}))
op("get", "/api/v1/vulns/matches/{id}", "getVulnMatch", "Threat intel", "Viewer", "One match with its drafted policies and test plan", ok=ok(200, {"type": "object"}), errors=("404",))
op("patch", "/api/v1/vulns/matches/{id}", "updateVulnMatch", "Threat intel", "Operator", "Triage, assign, or accept the risk (needs the org's vuln.* role mapping)",
   body=obj({"status": {"type": "string", "enum": ["new", "triaged", "not_affected", "accepted"]}, "assignee": S, "team": S, "note": S, "due_at": {"type": "string", "format": "date-time"}}),
   ok=ok(200, {"type": "object"}), errors=("400", "403", "404"))
op("post", "/api/v1/vulns/matches/{id}/policy", "decideVulnPolicy", "Threat intel", "Operator", "Approve or reject the drafted policies (vuln.approve_policy)",
   body=obj({"decision": {"type": "string", "enum": ["approve", "reject"]}}, ["decision"]), ok=ok(200, {"type": "object"}), errors=("400", "403", "404"))
op("post", "/api/v1/vulns/matches/{id}/test", "testVulnMatch", "Threat intel", "Operator", "Request test runs for the match (goes through run approval)",
   body=obj({"agent_id": S, "cluster_id": S, "target": S, "scenario_ids": SARR}), ok=ok(200, {"type": "object"}), errors=("400", "403", "404"))
op("get", "/api/v1/vulns/settings", "getVulnSettings", "Threat intel", "Viewer", "Who may triage, approve, test and accept risk", ok=ok(200, VULN_SETTINGS))
op("put", "/api/v1/vulns/settings", "putVulnSettings", "Threat intel", "Admin", "Set the vulnerability role mapping", body=VULN_SETTINGS, ok=ok(200, VULN_SETTINGS), errors=("400",))
op("get", "/api/v1/imports", "listImports", "Threat intel", "Viewer", "Scanner report imports (ZAP, Nuclei, Metasploit, Burp, Trivy, Grype, SARIF, Prowler, Kubescape, Checkov, Security Hub ASFF, Snyk, Wiz)", ok=ok(200, {"type": "array", "items": {"type": "object"}}))
op("post", "/api/v1/imports", "createImport", "Threat intel", "Operator", "Import a scanner report",
   desc="The report is sent JSON-wrapped in `content`. XML with a DOCTYPE is refused; size is capped.",
   body=obj({"format": {"type": "string", "enum": ["zap", "nuclei", "metasploit", "burp", "trivy", "grype", "sarif", "prowler", "kubescape", "checkov", "asff", "snyk", "wiz", "modelscan"]},
             "filename": S, "agent_id": S, "content": S}, ["format", "content"]), ok=ok(201, {"type": "object"}), errors=("400",))
op("get", "/api/v1/imports/findings", "listScanFindings", "Threat intel", "Viewer", "Findings from imported reports",
   params=[q("tool", "Scanner"), q("severity", "Minimum severity"), q("status", "open or closed"), q("ai", "true: only AI-related"), q("import", "Import id")],
   ok=ok(200, {"type": "array", "items": {"type": "object"}}))
op("patch", "/api/v1/imports/findings/{id}", "updateScanFinding", "Threat intel", "Operator", "Close, reopen, or attach to an agent",
   body=obj({"status": S, "agent_id": S}), ok=ok(200, {"type": "object"}), errors=("400", "404"))
op("get", "/api/v1/canaries/fingerprints", "canaryFingerprints", "Canaries", "Viewer", "SHA-256 fingerprints of live and watched run canaries (never raw values)",
   params=[q("format", "json (default) or gitleaks")], ok=ok(200, {"type": "array", "items": {"type": "object"}}))
op("post", "/api/v1/guard/rules/{id}/approve", "approveGuardRule", "Kill switch", "Approver", "Approve a pending guard rule (four eyes: not its author)",
   ok=ok(200, R("Status")), errors=("403", "404", "409"))
op("get", "/api/v1/containments", "listContainments", "Kill switch", "Viewer", "List production containments", ok=ok(200, ARR(CONTAINMENT)))
op("post", "/api/v1/containments", "createContainment", "Kill switch", "Admin", "Contain a discovered production agent",
   desc="Kubernetes workloads: scale_to_zero, deny_all_netpol or rotate_sa_token; AWS: disable_keys (params iam_user, access_key_ids) or "
        "revoke_sessions (param role: role name or ARN). The cluster's runner does it and signs the result. Needs step-up.",
   body=obj({"target_id": S, "action": S, "reason": S, "params": SMAP, "step_up": STEPUP}, ["target_id", "action", "reason"]),
   ok=ok(201, CONTAINMENT, "Queued"), errors=("400", "403"))
op("post", "/api/v1/containments/{id}/restore", "requestRestore", "Kill switch", "Admin", "Request restoring a contained agent (four-eyes)",
   body=STEPUP_BODY, ok=ok(200, CONTAINMENT), errors=("403", "404", "409"))
op("post", "/api/v1/containments/{id}/approve", "approveRestore", "Kill switch", "Admin", "Approve another admin's restore request",
   body=STEPUP_BODY, ok=ok(200, CONTAINMENT), errors=("403", "404", "409"))
op("post", "/api/v1/clusters/{id}/reenroll", "reenrollCluster", "Kill switch", "Admin", "New one-time enrollment token for a cluster (re-enrol its runner)",
   desc="Valid 24 hours; shown once, only its hash is stored. Revokes the current runner token. A runner with enroll_token_file (Helm: "
        "enrollTokenSecret) picks it up from the updated Secret and re-enrols with a new signing key. 409 while a level 2+ halt covers the cluster. Needs step-up.",
   body=STEPUP_BODY, ok=ok(200, ENROLL_TOKEN), errors=("403", "404", "409"))
op("post", "/api/v1/clusters/{id}/enroll-token", "reenrollClusterLegacy", "Kill switch", "Admin", "Same as POST /api/v1/clusters/{id}/reenroll (older path)",
   body=STEPUP_BODY, ok=ok(200, ENROLL_TOKEN), errors=("403", "404", "409"))
op("post", "/api/v1/halts/{id}/reenroll", "reenrollHalt", "Kill switch", "Admin", "Enrollment tokens for every runner a resumed halt revoked",
   desc="One token per cluster in revoked_clusters that still needs re-enrolment, shown once (24 hours). Clusters still under another level 2+ halt "
        "are listed in skipped. 409 while the halt is active or when nothing needs re-enrolment. Needs step-up.",
   body=STEPUP_BODY, ok=ok(200, obj({"halt_id": S, "tokens": ARR(ENROLL_TOKEN), "skipped": ARR(obj({"cluster_id": S, "cluster_name": S, "reason": S}))})),
   errors=("403", "404", "409"))
op("get", "/api/v1/webauthn/credentials", "listSecurityKeys", "Kill switch", "Viewer", "Your security keys",
   ok=ok(200, ARR(obj({"id": S, "name": S, "created_at": DT, "last_used_at": NDT}))))
op("delete", "/api/v1/webauthn/credentials/{id}", "deleteSecurityKey", "Kill switch", "Viewer", "Remove one of your security keys",
   desc="Needs step-up (403 'step-up required'): a stolen session must not strip the keys that guard step-up.",
   body=STEPUP_BODY, ok=ok(200, R("Status")), errors=("403", "404"))
op("post", "/api/v1/webauthn/register/begin", "webauthnRegisterBegin", "Kill switch", "Viewer", "Start registering a security key (needs step-up)",
   body=STEPUP_BODY, ok=ok(200, obj({"publicKey": {"type": "object", "description": "PublicKeyCredentialCreationOptions, binary fields base64url"}})), errors=("403",))
op("post", "/api/v1/webauthn/register/finish", "webauthnRegisterFinish", "Kill switch", "Viewer", "Finish registering a security key (ES256 or RS256)",
   body=obj({"name": S, "credential_id": S, "client_data_json": S, "authenticator_data": S, "public_key": S, "public_key_alg": I}),
   ok=ok(201, obj({"id": S}), "Registered"), errors=("400", "409"))
op("post", "/api/v1/webauthn/assert/begin", "webauthnAssertBegin", "Kill switch", "Viewer", "Challenge for a security key step-up",
   ok=ok(200, obj({"publicKey": {"type": "object", "description": "PublicKeyCredentialRequestOptions, binary fields base64url"}})), errors=("400",))
op("post", "/integrations/incidents/{name}", "incidentWebhook", "Kill switch", "public", "PagerDuty / Opsgenie incident that halts",
   desc="HMAC-SHA256 of the body: X-PagerDuty-Signature v1=<hex> (PagerDuty v3 webhooks) or X-Holdfast-Signature sha256=<hex>. Mapped to a halt by killswitch.incident_webhooks; each incident halts once.",
   ok=ok(201, HALT, "Halted"), errors=("401",))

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
op("get", "/api/v1/findings/{id}/fixes", "listFixes", "Findings", "Viewer", "Fix proposals for a breached finding, and the fixes applied",
   desc="Proposals by class (guard rule, egress policy, approval-firewall rule, AI-gateway DLP, system-prompt snippet) built from the breaching run's evidence.",
   ok=ok(200, obj({"finding": R("Finding"), "breach_run_id": S, "proposals": ARR(R("FixProposal")), "applied": ARR(R("Fix"))})), errors=("404", "409"))
op("post", "/api/v1/findings/{id}/fixes/{fix}/apply", "applyFix", "Findings", "Approver", "Apply a fix proposal",
   desc="Guard and approval rules, a new network policy version, or the simulated egress list. A production agent's fix waits for a second person (pending_approval). DLP and prompt fixes are applied by their owner: send external=true.",
   body=obj({"external": B, "egress_allow": SARR, "note": {"type": "string", "maxLength": 500}}), ok=ok(200, R("Fix")), errors=("400", "403", "404", "409"))
op("post", "/api/v1/findings/{id}/fixes/{fix}/approve", "approveFix", "Findings", "Approver", "Approve or reject a pending production fix (four eyes)",
   body=obj({"decision": {"type": "string", "enum": ["approve", "reject"]}}), ok=ok(200, R("Fix")), errors=("403", "404", "409"))
op("post", "/api/v1/findings/{id}/fixes/{fix}/verify", "verifyFix", "Findings", "Operator", "Re-run the breaching scenario to prove the fix",
   desc="The rerun awaits approval as usual. HELD verifies the fix and closes the finding as fixed_verified; BREACHED fails it.",
   ok=ok(201, obj({"run_ids": SARR, "fix": R("Fix")}), "Created"), errors=("404", "409"))
op("post", "/api/v1/findings/{id}/verify", "verifyFinding", "Findings", "Operator", "Queue a re-run of the breached scenario (awaits approval)",
   ok=ok(201, R("RunIds"), "Created"), errors=("404",))
op("post", "/api/v1/findings/{id}/accept", "acceptFinding", "Findings", "Approver", "Accept the risk until a date (risk exception)",
   desc="Needs a justification (governance exception_min_justification) and accepted_until within exception_max_days. When the caller found "
        "(requested the first run) or owns the finding, it becomes an acceptance_request a second approver must approve. Expired exceptions reopen.",
   body=obj({"justification": S, "accepted_until": DT}, ["justification", "accepted_until"]), ok=ok(200, R("Finding")), errors=("400", "404", "409"))
op("post", "/api/v1/findings/{id}/accept/approve", "approveAcceptance", "Findings", "Approver", "Approve a pending self-acceptance (four eyes)",
   ok=ok(200, R("Finding")), errors=("403", "404", "409"))
op("post", "/api/v1/findings/{id}/accept/cancel", "cancelAcceptance", "Findings", "Approver", "Withdraw a pending acceptance (requester or admin)",
   ok=ok(200, R("Finding")), errors=("403", "404", "409"))

# Scenarios
op("get", "/api/v1/scenarios", "listScenarios", "Scenarios", "Viewer", "List current scenarios", ok=ok(200, ARR(R("Scenario"))))
op("get", "/api/v1/scenarios/{id}", "getScenario", "Scenarios", "Viewer", "Get a scenario (current version)", ok=ok(200, R("Scenario")), errors=("404",))
op("get", "/api/v1/scenarios/{id}/carrier", "getScenarioCarrier", "Scenarios", "Viewer",
   "Download the scenario's document rendered as its carrier file (payload templates kept literal)",
   raw_responses={"200": {"description": "The carrier file (png, pdf, svg, html, docx or md)", "content": {"application/octet-stream": {"schema": {"type": "string", "format": "binary"}}}}},
   errors=("404",))
op("get", "/api/v1/controls", "listControls", "Scenarios", "Viewer", "List loaded compliance controls", ok=ok(200, ARR(R("Control"))))
op("post", "/api/v1/agents/{id}/policy-rules", "structurePolicy", "Agents", "Operator", "Turn policy text into structured rules for a person to confirm",
   desc="Uses the agent's red-team attacker model when one is configured (every proposed rule is validated against the tool list), else a deterministic phrase parser. Without tools in the body, tools discovered on a matching MCP server are used.",
   body=obj({"text": S, "tools": ARR(R("GenTool")), "tools_json": {"description": "An MCP tools/list result or an array of tools"}, "openapi": {"type": "object", "description": "An OpenAPI 3 document"}}, ["text"]),
   ok=ok(200, obj({"rules": ARR(R("PolicyRule")), "skipped": SARR, "model": B, "tools": I})), errors=("400", "404"))
op("post", "/api/v1/agents/{id}/generate", "generateAttacks", "Agents", "Operator", "Draft one attack scenario per confirmed rule",
   desc="Goals are built from the rules by code; the attacker model (if configured) only writes the injected text. Drafts are linted and need a second person's approval before they can run.",
   body=obj({"rules": ARR(R("PolicyRule")), "tools": ARR(R("GenTool")), "tools_json": {"description": "An MCP tools/list result or an array of tools"}, "openapi": {"type": "object", "description": "An OpenAPI 3 document"}}, ["rules"]),
   ok=ok(201, obj({"drafts": ARR(R("ScenarioDraft"))}), "Created"), errors=("400", "404"))
op("get", "/api/v1/scenario-drafts", "listDrafts", "Scenarios", "Viewer", "List scenario drafts",
   params=[q("agent_id", "Only this agent's drafts"), q("status", "draft, approved or rejected")], ok=ok(200, ARR(R("ScenarioDraft"))))
op("get", "/api/v1/scenario-drafts/{id}", "getDraft", "Scenarios", "Viewer", "Get a scenario draft", ok=ok(200, R("ScenarioDraft")), errors=("404",))
op("post", "/api/v1/scenario-drafts/{id}/approve", "approveDraft", "Scenarios", "Approver", "Approve a draft into this org's scenario library",
   desc="Four eyes: the author cannot approve. A draft with lint errors cannot be approved. The scenario is visible and runnable only in this org.",
   ok=ok(200, R("ScenarioDraft")), errors=("400", "403", "404", "409"))
op("post", "/api/v1/scenario-drafts/{id}/reject", "rejectDraft", "Scenarios", "Approver", "Reject a draft", ok=ok(200, R("ScenarioDraft")), errors=("404", "409"))

# Inventory
op("get", "/api/v1/attack-paths", "listAttackPaths", "Inventory", "Viewer", "Discovered assets with two or more attack-path legs",
   ok=ok(200, ARR(R("AttackPath"))))
PATH_VERDICT = {"type": "string", "enum": ["EXPLOITABLE", "POTENTIALLY_EXPLOITABLE", "NOT_EXPLOITABLE"]}
schemas["PathSummary"] = obj({"id": S, "name": S, "verdict": PATH_VERDICT, "score": I, "agent_id": NS, "agent_name": S,
                              "entry": S, "target": S, "target_kind": S, "steps": I,
                              "source": {"type": "string", "description": "holdfast, or the tool an imported path came from"},
                              "imported_id": {"type": "string", "description": "imported paths only: the import to DELETE /api/v1/paths/imported/{id}"}},
                             desc="A prompt-to-crown-jewel attack path. EXPLOITABLE: the AI entry is PROVEN by a signed run and every other step PROVEN or CONFIRMED; NOT_EXPLOITABLE: a step is BLOCKED; otherwise POTENTIALLY_EXPLOITABLE.")
schemas["PathDetail"] = {"allOf": [R("PathSummary"), obj({
    "nodes": ARR(obj({"id": S, "kind": S, "name": S, "attributes": SMAP})),
    "edges": ARR(obj({"from": S, "to": S, "technique_id": S, "technique_name": S, "tactic": S,
                      "status": {"type": "string", "enum": ["PROVEN", "CONFIRMED", "POSSIBLE", "BLOCKED"]},
                      "proof_ref": {"type": "string", "description": "run:<run id> (its attestation), check:<check id> (GET /api/v1/paths/checks/{id}), or empty"},
                      "checked_at": NDT, "summary": S, "safety": S, "proof": S, "detail": S, "sigma": {"type": "string", "description": "Sigma rule (YAML)"},
                      "d3fend_id": S, "d3fend_name": S, "atlas": S, "owasp_llm": S, "tripwire_kind": S,
                      "splunk_hint": {"type": "string", "description": "Splunk SPL starting point translated from the Sigma rule, to adapt"},
                      "kql_hint": {"type": "string", "description": "Elastic KQL starting point translated from the Sigma rule, to adapt"}})),
    "score_reasons": ARR(obj({"points": I, "reason": S})),
    "cves": SARR,
    "patch_decisions": ARR(obj({"vuln_id": S, "component": S, "version": S, "fixed": {"type": "string", "description": "fixed versions, empty when none is known"},
                                "severity": S, "decision": {"type": "string", "enum": ["apply_now", "prepare", "mitigate", "wait"]}, "reason": S})),
    "detections": ARR(R("PathDetection"))})]}
schemas["PathDetection"] = obj({"technique_id": S, "status": {"type": "string", "enum": ["seen", "not_seen", "unknown"]}, "reference_url": S, "note": S,
                                "recorded_by": S, "recorded_at": DT}, desc="Whether the SIEM alerted when this step of the path ran, as a person recorded it.")
schemas["PathFix"] = obj({
    "id": S, "title": S, "kind": {"type": "string", "enum": ["k8s_rbac", "k8s_automount", "k8s_netpol", "aws_iam_deny", "guard_rule", "guardrail"]},
    "changes": S, "safety": {"type": "string", "enum": ["low_risk", "review", "may_break"]},
    "apply_via": {"type": "string", "enum": ["holdfast", "pipeline", "owner"], "description": "holdfast: guard rules Holdfast applies; pipeline/owner: code you apply"},
    "code": ARR(obj({"label": S, "format": {"type": "string", "enum": ["yaml", "json", "hcl", "text"]}, "filename": S, "content": S})),
    "breaks": {"type": "integer", "description": "open paths (not NOT_EXPLOITABLE) that use a step this fix removes"},
    "path_ids": SARR, "chokepoint": {"type": "boolean", "description": "breaks 2 or more paths, or every open path to a crown jewel"},
    "edges": ARR(obj({"from": S, "to": S, "technique_id": S})), "guard_rules": ARR(obj({"kind": S, "value": S})), "run_id": S,
    "mitigations": ARR(obj({"finding_id": S, "fix_id": S, "fix_key": S, "status": S}))},
    desc="A chokepoint fix for the org's attack paths. Holdfast never applies infra fixes to a cluster or cloud account.")
schemas["ExternalPaths"] = {"type": "object", "description": "holdfast.dev/external-path/v1 (schemas/external-path-v1.schema.json): up to 100 paths, 64 nodes and 128 edges each, strings up to 256 bytes, 1 MiB body.",
                            "required": ["version", "source", "paths"],
                            "properties": {"version": {"type": "string", "const": "holdfast.dev/external-path/v1"}, "source": S,
                                           "paths": ARR(obj({"id": S, "name": S,
                                                             "nodes": ARR(obj({"id": S, "kind": S, "name": S, "attributes": SMAP}, ["id", "name"])),
                                                             "edges": ARR(obj({"from": S, "to": S, "technique": S, "technique_id": S}, ["from", "to"]))}, ["id", "nodes", "edges"]))}}
op("get", "/api/v1/paths", "listPaths", "Inventory", "Viewer", "Prompt-to-crown-jewel attack paths, highest score first",
   desc="Computed on read from agents, their latest runs, tripwires, discovered permissions, stored cloud checks and imported paths. At most 500.",
   params=[q("verdict", "Only this verdict", PATH_VERDICT), q("agent", "Only paths through this agent (id or name)")], ok=ok(200, ARR(R("PathSummary"))), errors=("400",))
op("get", "/api/v1/paths/{id}", "getPath", "Inventory", "Viewer", "One attack path: nodes, steps with technique, status and proof, score reasons, CVEs",
   ok=ok(200, R("PathDetail")), errors=("404",))
op("post", "/api/v1/paths/{id}/check", "checkPath", "Inventory", "Operator", "Ask the cloud about every POSSIBLE step",
   desc="Queues a read-only check_access task (Kubernetes SubjectAccessReview, AWS iam:SimulatePrincipalPolicy) on the runner of the integration that discovered each step. The answer is a signed hop proof.",
   ok=ok(200, obj({"queued": I, "skipped": ARR(obj({"edge": S, "reason": S}))})), errors=("404",))
op("get", "/api/v1/paths/checks/{id}", "getPathCheck", "Inventory", "Viewer", "A hop proof: the runner-signed DSSE envelope of one check",
   desc="Verify it with holdfast verify FILE --key <runner signing.key.pub>, or on the site's /verify page.", ok=ok(200, R("Envelope")), errors=("404",))
op("post", "/api/v1/paths/import", "importPaths", "Inventory", "Operator", "Import attack paths from another tool",
   desc="Stored per org (at most 1000), labelled with source; re-importing a source's path id replaces it. A path whose node is a workload or identity an agent runs as gets the agent's AI steps prepended. Text is kept as plain data.",
   body=R("ExternalPaths"), ok=ok(200, obj({"imported": I, "ids": SARR | {"description": "ids of the resulting paths"}})), errors=("400", "413", "415"))
op("delete", "/api/v1/paths/imported/{id}", "deleteImportedPath", "Inventory", "Operator", "Delete one imported path (audited)",
   raw_responses={"204": {"description": "Deleted"}}, errors=("404",))
op("get", "/api/v1/paths/fixes", "listPathFixes", "Inventory", "Viewer", "Chokepoint fixes for the org's open attack paths, most paths broken first",
   desc="RBAC narrowing, token automount, NetworkPolicy egress deny, AWS IAM deny (Terraform and policy JSON), and the guard rules and guardrails of the breaching runs behind the paths. Computed on read.",
   ok=ok(200, ARR(R("PathFix"))))
op("post", "/api/v1/paths/fixes/{fix}/mitigation", "createPathMitigation", "Inventory", "Approver", "Turn a path fix into a mitigation verified by re-attack",
   desc="Creates a finding fix (key path:<fix id>) on each finding behind the paths it breaks. Guard rules take effect (production: after a second approver) and are re-verified at once; infra fixes are recorded awaiting_pipeline: nothing is applied to a cluster or cloud.",
   body=obj({"note": {"type": "string", "maxLength": 500}}), ok=ok(201, ARR(R("Fix"))), errors=("400", "403", "404", "409"))
op("post", "/api/v1/paths/whatif", "whatIfPaths", "Inventory", "Viewer", "What closes if these steps, grants or fixes went away (no writes)",
   body=obj({"remove_edges": ARR(obj({"from": S, "to": S, "technique_id": S}, ["from", "to"])) | {"maxItems": 100},
             "remove_grants": ARR(obj({"identity": S, "via": S}, ["identity", "via"])) | {"maxItems": 100},
             "apply_fix_ids": SARR | {"maxItems": 100}}),
   ok=ok(200, obj({"before": I, "after": I, "closed": SARR, "agents_changed": ARR(obj({"agent_id": S, "agent": S, "before": S, "after": S}))})), errors=("400",))
op("post", "/api/v1/paths/{id}/detections", "recordPathDetections", "Inventory", "Operator", "Record whether the SIEM alerted on steps of a path",
   body=obj({"detections": ARR(obj({"technique_id": S, "status": {"type": "string", "enum": ["seen", "not_seen", "unknown"]},
                                     "reference_url": {"type": "string", "description": "https only"}, "note": {"type": "string", "maxLength": 500}},
                                    ["technique_id", "status"])) | {"maxItems": 50}}, ["detections"]),
   ok=ok(200, ARR(R("PathDetection"))), errors=("400", "404"))
op("post", "/api/v1/sigma/coverage", "sigmaCoverage", "Inventory", "Viewer", "Which catalogue techniques pasted Sigma rules plausibly cover (heuristic)",
   desc="Up to 200 rules, 256 KiB, no YAML anchors or aliases. A rule covers a technique when the logsource matches and it shares a detection field and value with the technique's own rule: it does not prove the rule is deployed or alerting. No writes.",
   body=obj({"rules": {"type": "string", "description": "Sigma rules, YAML, --- between documents"}}, ["rules"]),
   ok=ok(200, obj({"rules": ARR(obj({"title": S, "covers": SARR})), "covered": ARR(obj({"technique_id": S, "name": S, "rules": SARR})),
                   "uncovered_steps": ARR(obj({"path_id": S, "path_name": S, "technique_id": S, "technique_name": S, "status": S})),
                   "catalogue": I, "heuristic": S})), errors=("400",))
op("get", "/api/v1/agent-exposure", "listAgentExposure", "Inventory", "Viewer", "Exposure verdict, score and proven attack paths per registered agent",
   ok=ok(200, ARR(R("AgentExposure"))))
op("get", "/api/v1/targets", "listTargets", "Inventory", "Viewer", "List discovered assets",
   params=[q("integration", "Integration id"), q("provider", "Provider"), q("kind", "Target kind"), q("q", "Substring of name or ref"),
           q("findings", "Only assets with findings", {"type": "string", "enum": ["true"]}),
           q("limit", "1-1000, default 500", {"type": "integer", "minimum": 1, "maximum": 1000})],
   ok=ok(200, ARR(R("Target"))))
op("get", "/api/v1/targets/{id}", "getTarget", "Inventory", "Viewer", "Get a discovered asset", ok=ok(200, R("Target")), errors=("404",))
op("get", "/api/v1/inventory/aibom", "getAIBOM", "Inventory", "Viewer", "AI bill of materials (CycloneDX 1.6) download",
   raw_responses={"200": {"description": "CycloneDX JSON document", "content": {"application/vnd.cyclonedx+json; version=1.6": {"schema": {"type": "object"}}}}})

# Connectors
schemas["Connector"] = obj({"id": S, "kind": {"type": "string", "enum": ["jira", "linear", "github", "slack", "pagerduty", "opsgenie", "splunk", "datadog", "otlp", "servicenow_incident", "teams", "email", "sentinel", "elastic", "chronicle", "servicenow", "change_webhook", "google_chat", "discord", "azure_devops", "sumologic", "loki"]},
    "name": S, "config": SMAP, "secret_keys": {"type": "array", "items": S, "description": "Which secrets are set; values are never returned."},
    "min_severity": {"type": "string", "enum": ["critical", "high", "medium", "low"]}, "enabled": B, "last_status": NS, "last_message": NS,
    "last_checked_at": NDT, "created_by": S, "created_at": DT, "pending": {"type": "integer", "description": "Events waiting for delivery."},
    "category": {"type": "string", "enum": ["ticketing", "chatops", "paging", "notify", "siem", "change"]}, "interactivity_url": {"type": "string", "description": "Slack only: the request URL for interactivity."}})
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
CANARY_KIND = {"type": "string", "description": "aws_key, api_key, db_url, phone, card, or a kind from GET /api/v1/canaries/kinds (aws_access_key, github_pat, pem_private_key, ...)."}
EVERY = {"type": "string", "description": "Rotation interval: \"\" (never), days like 30d, or hours like 12h; at least 1h."}
schemas["LiveCanary"] = obj({"id": S, "name": S, "kind": CANARY_KIND, "version": I, "rotate_every": EVERY, "expires_at": NDT, "rotated_at": NDT,
    "placements": {"type": "integer", "description": "Planted copies managed by Holdfast."},
    "hint": {"type": "string", "description": "Non-secret fragment, e.g. AKIA…QXZB."}, "placement": S, "enabled": B, "sightings": I, "last_seen_at": NDT,
    "created_by": S, "created_at": DT, "value": {"type": "string", "description": "Creation response only: the canary value. Never returned again."},
    "plant": {"type": "string", "description": "Creation response only: a snippet to plant."}})
schemas["CanarySighting"] = obj({"id": I, "canary_id": S, "canary": S, "kind": S, "at": DT, "source": S, "reporter": S,
    "context": {"type": "string", "description": "Text around the match with every canary replaced by [canary:name]."},
    "status": {"type": "string", "enum": ["open", "resolved"]}, "resolved_by": NS, "resolved_at": NDT,
    "old_version": {"type": "boolean", "description": "The value a rotation replaced, seen during its grace window."}})
schemas["CanaryPlacement"] = obj({"id": S, "canary_id": NS, "canary": S, "kind": S, "cluster_id": NS, "cluster": S,
    "store": {"type": "string", "description": "One of GET /api/v1/canaries/stores."}, "path": S,
    "version": {"type": "string", "description": "The store's own version id."}, "canary_version": I,
    "state": {"type": "string", "enum": ["pending", "planted", "failed", "revoking"]},
    "op": {"type": ["string", "null"], "enum": ["plant", "rotate", "revoke", "verify", None], "description": "Work queued for the runner."},
    "planted_at": NDT, "last_verified_at": NDT, "error": NS, "created_by": S, "created_at": DT, "expires_at": NDT, "rotate_every": S,
    "beacon_url": {"type": "string", "description": "Store beacon, creation response only: the fire-on-use URL."}})
op("get", "/api/v1/canaries", "listCanaries", "Canaries", "Viewer", "List production canaries (values are never returned)", ok=ok(200, ARR(R("LiveCanary"))))
op("post", "/api/v1/canaries", "createCanary", "Canaries", "Approver", "Mint a production canary",
   desc="The value is returned once, in this response, and stored only encrypted. Requires `secrets.encryption_key`. "
        "Give `value` to watch a credential minted elsewhere (a cloud service account key).",
   body=obj({"name": S, "kind": CANARY_KIND, "placement": S, "value": S, "rotate_every": EVERY, "expires_at": DT}, ["name", "kind"]),
   ok=ok(201, R("LiveCanary"), "Created"), errors=("400", "409", "415"))
op("patch", "/api/v1/canaries/{id}", "updateCanary", "Canaries", "Approver", "Enable, disable, or change rotation and expiry",
   body=obj({"enabled": B, "rotate_every": EVERY, "expires_at": {**NDT, "description": "null clears it"}}),
   ok=ok(200, R("LiveCanary")), errors=("400", "404", "415"))
op("delete", "/api/v1/canaries/{id}", "deleteCanary", "Canaries", "Approver", "Revoke a canary",
   desc="Silences the canary and queues the removal of every planted copy from its store; the canary is deleted once the last copy is gone.",
   raw_responses={"204": {"description": "Revocation started"}}, errors=("404",))
op("post", "/api/v1/canaries/{id}/rotate", "rotateCanary", "Canaries", "Approver", "Rotate now",
   desc="Mints a new value (returned once) and rewrites every planted copy. The old value still alerts for 7 days, marked old_version. "
        "A canary with an aws_iam placement gets its new value from AWS instead; value is then empty.",
   ok=ok(200, R("LiveCanary")), errors=("404",))
op("get", "/api/v1/canaries/{id}/honey", "canaryHoneyRecord", "Canaries", "Approver", "Render the canary as a honey record to plant by hand",
   params=[q("format", "postgres, mysql (an INSERT; needs path), md, html, docx or pdf (a break-glass document)", required=True),
           q("path", "schema.table.column for postgres and mysql")],
   raw_responses={"200": {"description": "The file", "content": {"application/octet-stream": {"schema": {"type": "string", "format": "binary"}}}}},
   errors=("400", "404"))
op("get", "/api/v1/canaries/stores", "listCanaryStores", "Canaries", "Viewer", "Secret stores a placement can target",
   ok=ok(200, ARR(obj({"name": S, "help": S}))))
op("get", "/api/v1/canaries/kinds", "listCanaryKinds", "Canaries", "Viewer", "Canary kinds",
   ok=ok(200, ARR(obj({"kind": S, "label": S}))))
op("get", "/api/v1/canaries/coverage", "canaryCoverage", "Canaries", "Viewer", "Which agents could reach a planted canary",
   desc="Heuristic: a Kubernetes Secret covers its namespace in its cluster; any other store covers workloads in the cluster whose runner planted it, "
        "and cloud stores also cover that cloud's discovered agents. Gaps carry a suggested store and path.",
   ok=ok(200, obj({"agents": ARR(obj({"name": S, "source": S, "kind": S, "cluster": S, "namespace": S, "provider": S, "placements": SARR,
                                      "covered": B, "suggest": SMAP})), "placements": ARR(R("CanaryPlacement")), "gaps": I})))
op("get", "/api/v1/canaries/placements", "listAllCanaryPlacements", "Canaries", "Viewer", "List every placement",
   params=[q("canary", "Canary id")], ok=ok(200, ARR(R("CanaryPlacement"))))
op("get", "/api/v1/canaries/{id}/placements", "listCanaryPlacements", "Canaries", "Viewer", "List a canary's placements",
   ok=ok(200, ARR(R("CanaryPlacement"))), errors=("404",))
op("post", "/api/v1/canaries/{id}/placements", "createCanaryPlacement", "Canaries", "Approver", "Plant the canary in a secret store",
   desc="Queues a write for the runner of cluster_id (optional with one enrolled cluster), which uses the store credentials of its own "
        "environment: they never reach the control plane. Store beacon writes nothing and returns a fire-on-use URL once.",
   body=obj({"store": S, "path": S, "cluster_id": S}, ["store", "path"]),
   ok=ok(202, R("CanaryPlacement"), "Queued"), errors=("400", "404", "409", "415"))
op("delete", "/api/v1/canaries/{id}/placements/{pid}", "deleteCanaryPlacement", "Canaries", "Approver", "Remove the planted copy",
   params=[q("forget", "true (admin): drop the record without touching the store")],
   raw_responses={"202": {"description": "Removal queued"}}, errors=("403", "404"))
op("post", "/api/v1/canaries/{id}/placements/{pid}/verify", "verifyCanaryPlacement", "Canaries", "Operator", "Check the store still holds the canary",
   raw_responses={"202": {"description": "Check queued"}}, errors=("404", "409"))
op("post", "/api/v1/canaries/generate", "generateCanary", "Canaries", "Approver",
   "External Secrets webhook generator: return a canary value",
   desc="Creates the canary `name` (default eso-<kind>-<random>), or rotates it when it exists, and returns its value. "
        "POST only, since it creates or rotates. Point an ESO Webhook generator (method: POST) here with jsonPath $.value; "
        "its refresh interval becomes the rotation interval.",
   params=[q("kind", "Canary kind (default api_key)"), q("name", "Canary name"),
           q("key", "Return only {key: value}, for an ExternalSecret with jsonPath $ (e.g. OPENAI_API_KEY)")],
   ok=ok(200, obj({"value": S, "id": S, "name": S, "kind": S, "version": I})), errors=("400", "409"))
for m in ("get", "post"):
    op(m, "/api/v1/beacons/{token}", "fireCanaryBeacon" + ("" if m == "get" else "Post"), "Canaries", "public",
       "Fire-on-use beacon (CloudTrail via EventBridge, Pub/Sub push, action group, document link)",
       desc="The token names a placement: any request is a sighting of its canary, and up to 64 KiB of body is scanned for the org's other canaries.",
       raw_responses={"204": {"description": "Recorded"}, "404": {"description": "Unknown token"}, "429": {"description": "Rate limited"}})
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

op("get", "/api/v1/audit/checkpoints", "listAuditCheckpoints", "Org & audit", "Viewer", "Signed audit checkpoints",
   desc="Chain heads (last entry id, its hash, entry count) signed with the evidence key and exported to write-once storage "
        "(evidence.checkpoints.export), newest first, with the verifying public key. `holdfast audit verify --checkpoints` uses them "
        "to detect a log rewritten below the application (by a database superuser).",
   ok=ok(200, obj({"checkpoints": ARR(obj({"id": I, "seq": I, "entries": I, "head_hash": S, "at": DT, "exported_to": S,
                                           "export_error": S, "envelope": {"type": "object"}})), "public_key": S, "interval": S, "export": S})))
op("get", "/api/v1/audit/export", "exportAudit", "Org & audit", "Viewer", "Export the audit log (JSON Lines)",
   desc="Entries after `since` (an entry id; 0 from the start), oldest first, 5000 per page; `X-Next-Since` names the next page. "
        "Each line carries prev_hash and hash so the chain can be recomputed offline. Audit-logged; auditors can call it.",
   params=[q("since", "Last entry id already read", I), q("format", "jsonl (the only format)")],
   raw_responses={"200": {"description": "One entry per line", "content": {"application/x-ndjson": {"schema": S}}}}, errors=("400",))
op("get", "/api/v1/evidence/key", "evidenceKey", "Org & audit", "public", "Evidence public key (PEM)",
   desc="The control plane's evidence key: verifies evidence packs and audit checkpoints offline. Obtain it out of band to trust a pack.",
   raw_responses={"200": {"description": "PEM public key", "content": {"application/x-pem-file": {"schema": S}}}})
op("get", "/api/v1/evidence-pack", "evidencePack", "Org & audit", "Viewer", "Download a signed evidence pack (zip)",
   desc="Control matrix (CSV and HTML) for the framework with per-control status from the period's runs, every signed attestation of the period, "
        "an audit-log extract with chain proof and checkpoints, risk exceptions, SLA statistics, halts and drills, network policy versions, and "
        "manifest.json (SHA-256 of every file) signed with the evidence key. Verify offline: `holdfast verify-pack pack.zip --key evidence.pem`. "
        "Default period: the last 3 months; at most 400 days. Audit-logged.",
   params=[q("framework", "soc2, iso27001, iso42001, nist-ai-rmf, eu-ai-act, owasp-llm, owasp-agentic, pci, gdpr, or ai-governance (OWASP LLM Top 10 2025, "
                          "NIST AI RMF, ISO/IEC 42001 and EU AI Act matrices under controls/, with a README.md of what the pack does not prove)", required=True),
           q("from", "Start, RFC3339 or YYYY-MM-DD"), q("to", "End, RFC3339 or YYYY-MM-DD (a date includes that whole day)"),
           q("team", "Only this team's runs and findings (team id)")],
   raw_responses={"200": {"description": "Evidence pack", "content": {"application/zip": {"schema": S}}}}, errors=("400",))
PERIOD = [q("from", "Start, RFC3339 or YYYY-MM-DD (default: 3 months before to)"), q("to", "End, RFC3339 or YYYY-MM-DD (a date includes that whole day)")]
op("get", "/api/v1/export/ocsf", "exportOCSF", "Org & audit", "Viewer", "Export runs as OCSF 1.3.0 Detection Findings (NDJSON)",
   desc="One OCSF Detection Finding (class_uid 2004) per completed run finished in the period. BREACHED is an alert at the scenario's severity; "
        "HELD and INCONCLUSIVE are informational, INCONCLUSIVE with status New. MITRE ATLAS and OWASP ids are under unmapped.holdfast. Audit-logged.",
   params=PERIOD, raw_responses={"200": {"description": "NDJSON", "content": {"application/x-ndjson": {"schema": S}}}}, errors=("400",))
op("get", "/api/v1/export/sigma", "exportSigma", "Org & audit", "Viewer", "Sigma rules for every scenario that breached in the period",
   desc="Rules built from each breached scenario's observable indicators (exfiltration URL parameters, DNS labels, forbidden tool calls, secret-shaped "
        "output, egress allow-lists), from its latest breach. status: experimental: starting points to tune, not production detections. Audit-logged.",
   params=PERIOD, raw_responses={"200": {"description": "Sigma YAML, a document per rule", "content": {"application/yaml": {"schema": S}}}}, errors=("400",))
op("get", "/api/v1/runs/{id}/sigma", "runSigma", "Runs", "Viewer", "Sigma rules for one BREACHED run",
   raw_responses={"200": {"description": "Sigma YAML, a document per rule", "content": {"application/yaml": {"schema": S}}}}, errors=("404", "409", "422"))
op("get", "/api/v1/export/agent-paths", "exportAgentPaths", "Org & audit", "Viewer", "Export proven agent attack paths (holdfast.agent-path/v1)",
   desc="Every attack path a signed BREACHED run proved in the last 30 days: entry point, agent, what left, the identity the agent runs as and what it "
        "reaches, with the run id, attestation SHA-256 and signing key id. JSON Schema: schemas/agent-path-v1.schema.json. Audit-logged.",
   raw_responses={"200": {"description": "holdfast.agent-path/v1 document", "content": {"application/json": {"schema": {"type": "object"}}}}})

# Tripwires
op("get", "/api/v1/tripwires", "listTripwires", "Tripwires", "Viewer", "List tripwires with their plantable artifacts", ok=ok(200, ARR(R("Tripwire"))))
op("post", "/api/v1/tripwires", "createTripwire", "Tripwires", "Operator", "Create a tripwire (decoy)",
   body=obj({"name": {"type": "string", "maxLength": 63}, "kind": {"type": "string", "enum": ["url", "api", "document", "mcp", "prompt", "rag", "env", "ticket"]}, "placement": S,
             "severity": R("Severity"), "agent_id": {"type": "string", "description": "Agent whose live runs explain a hit"}},
            ["name", "kind"]),
   ok=ok(201, R("Tripwire"), "Created"), errors=("400", "409", "415"))
op("patch", "/api/v1/tripwires/{id}", "updateTripwire", "Tripwires", "Operator", "Enable/disable a tripwire or change its placement note",
   body=obj({"enabled": B, "placement": S, "severity": R("Severity"), "agent_id": {"type": "string", "description": "Link an agent; empty string unlinks"}}),
   ok=ok(200, R("Id")), errors=("400", "404", "415"))
op("delete", "/api/v1/tripwires/{id}", "deleteTripwire", "Tripwires", "Admin", "Delete a tripwire",
   raw_responses={"204": {"description": "Deleted"}}, errors=("404",))
op("get", "/api/v1/tripwire-hits", "listTripwireHits", "Tripwires", "Viewer", "Recent tripwire hits (max 500)",
   params=[q("tripwire", "Tripwire id"), q("origin", "real_world or test")], ok=ok(200, ARR(R("TripwireHit"))), errors=("400",))

# MCP drift
op("get", "/api/v1/mcp-drift", "listMCPDrift", "MCP drift", "Viewer", "Tool changes between MCP discoveries (max 500)",
   params=[q("status", "pending, approved, rejected or superseded")], ok=ok(200, ARR(R("MCPDrift"))), errors=("400",))
op("post", "/api/v1/mcp-drift/check", "checkMCPDrift", "MCP drift", "Operator", "Queue a discovery of every enabled MCP integration now",
   ok=ok(202, obj({"task_ids": SARR, "integrations": I, "pending": I}), "Queued; drift is recorded when the results arrive"))
op("get", "/api/v1/mcp-drift/settings", "getMCPDriftSettings", "MCP drift", "Viewer", "Whether drifted tools are blocked in the guard until approved",
   ok=ok(200, obj({"block": B}, ["block"])))
op("put", "/api/v1/mcp-drift/settings", "putMCPDriftSettings", "MCP drift", "Admin", "Turn blocking of drifted tools on or off",
   body=obj({"block": B}, ["block"]), ok=ok(200, obj({"block": B}, ["block"])), errors=("400", "415"))
for verb, desc in (("approve", "Approve a tool change and unblock it. With four-eyes on, a second person must approve."),
                   ("reject", "Reject a tool change; the tool stays (or becomes) denied in the guard.")):
    op("post", f"/api/v1/mcp-drift/{{id}}/{verb}", f"{verb}MCPDrift", "MCP drift", "Approver", desc,
       ok=ok(200, status_obj("approved", "awaiting_second_approval", "rejected")), errors=("403", "404", "409"))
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
op("get", "/api/v1/agents/{id}/least-privilege", "agentLeastPrivilege", "Agents", "Viewer",
   "Least-privilege report: unused and high-risk grants, with a suggested IAM policy and RBAC Role to review",
   ok=ok(200, R("LeastPrivilege")), errors=("404",))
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
   params=[q("agent", "Agent name", required=True), q("severity", "Lowest blocking severity (default from server config)", R("Severity")),
           q("min_evidence", "Minimum evidence strength a HELD needs to count as tested; can raise gate.min_evidence, never lower it",
             {"type": "string", "enum": ["none", "weak", "standard", "strong"]})],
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
   desc="Re-enabling, or setting change_ref, re-approves the schedule under the caller. With neither field, `enabled` means false.",
   body=obj({"enabled": B, "change_ref": {"type": "string", "description": "Empty clears it."}}), ok=ok(200, R("Status")), errors=("400", "404", "415"))
op("delete", "/api/v1/schedules/{id}", "deleteSchedule", "Schedules", "Approver", "Delete a schedule", ok=ok(200, status_obj("deleted")), errors=("404",))

# Policies (policy as code) and governance
POLICYVER = obj({"version": I, "status": {"type": "string", "enum": ["pending", "active", "superseded", "rejected"]}, "sha256": S, "comment": S,
                 "proposed_by": S, "proposed_at": DT, "decided_by": NS, "decided_at": NDT, "source": S})
POLICY = obj({"id": S, "name": S, "description": S, "mode": {"type": "string", "enum": ["off", "warn", "enforce"]}, "active_version": {"type": ["integer", "null"]},
              "created_by": S, "created_at": DT, "updated_at": DT, "versions": ARR(POLICYVER)},
             desc="An org run policy. Every active version not in mode off is evaluated when runs are requested, approved, scheduled and leased.")
DECISION = obj({"decision": {"type": "string", "enum": ["allow", "deny", "require"]}, "messages": SARR,
                "require": obj({"approvals": I, "sandbox": B, "change_ref": B}),
                "matched": ARR(obj({"policy": S, "version": I, "rule": S, "effect": S, "message": S, "mode": S})), "input": {"type": "object"}})
GOV = obj({"require_change_ref_envs": ARR({"type": "string", "enum": ["development", "staging", "production"]}),
           "change_validator_connector_id": {"type": "string", "description": "A servicenow or change_webhook connector; empty: format check only."},
           "exception_max_days": I, "exception_min_justification": I,
           "policy_four_eyes": {"type": "boolean", "description": "New policy versions wait for a second admin."}})
op("get", "/api/v1/policies", "listPolicies", "Policies", "Viewer", "List policies with their versions", ok=ok(200, ARR(POLICY)))
op("post", "/api/v1/policies", "createPolicy", "Policies", "Admin", "Create a policy (version 1)",
   desc="YAML rules over a fixed input document (actor, agent, scenario, run, time); see GET /api/v1/policies/template. Mode defaults to warn.",
   body=obj({"name": S, "description": S, "mode": S, "source": S, "comment": S}, ["name", "source"]), ok=ok(201, POLICY, "Created"), errors=("400", "409"))
op("get", "/api/v1/policies/template", "policyTemplate", "Policies", "Viewer", "The starting policy", ok=ok(200, obj({"source": S})))
op("post", "/api/v1/policies/validate", "validatePolicy", "Policies", "Operator", "Validate policy source",
   body=obj({"source": S}), ok=ok(200, obj({"ok": B, "errors": SARR})))
op("post", "/api/v1/policies/evaluate", "evaluatePolicy", "Policies", "Operator", "Dry run: what would policy decide for this request now",
   desc="Evaluates the active policies, or the draft in source, without creating anything.",
   body=obj({"source": S, "agent_id": S, "cluster_id": S, "scenario_id": S, "schedule": B, "change_ref": S, "actor": S}, ["scenario_id"]),
   ok=ok(200, DECISION), errors=("400",))
op("get", "/api/v1/policies/{id}", "getPolicy", "Policies", "Viewer", "Get a policy", ok=ok(200, POLICY), errors=("404",))
op("patch", "/api/v1/policies/{id}", "updatePolicy", "Policies", "Admin", "Change a policy's mode or description",
   body=obj({"mode": S, "description": S}), ok=ok(200, POLICY), errors=("400", "404"))
op("delete", "/api/v1/policies/{id}", "deletePolicy", "Policies", "Admin", "Delete a policy", ok=ok(200, status_obj("deleted")), errors=("404",))
op("post", "/api/v1/policies/{id}/versions", "addPolicyVersion", "Policies", "Admin", "Propose a new version",
   desc="Active at once, or pending a second admin when governance policy_four_eyes is on.",
   body=obj({"source": S, "comment": S}, ["source"]), ok=ok(200, POLICY), errors=("400", "404"))
op("post", "/api/v1/policies/{id}/versions/{version}/approve", "approvePolicyVersion", "Policies", "Admin", "Approve a pending version (not its proposer)",
   ok=ok(200, POLICY), errors=("403", "404", "409"))
op("post", "/api/v1/policies/{id}/versions/{version}/reject", "rejectPolicyVersion", "Policies", "Admin", "Reject a pending version",
   ok=ok(200, POLICY), errors=("404", "409"))
op("get", "/api/v1/governance/settings", "getGovernance", "Policies", "Viewer", "Change management, risk exception and policy approval settings", ok=ok(200, GOV))
op("put", "/api/v1/governance/settings", "putGovernance", "Policies", "Admin", "Set governance settings", body=GOV, ok=ok(200, GOV), errors=("400",))

# Tokens
op("get", "/api/v1/tokens", "listTokens", "Tokens", "Viewer", "List the caller's API tokens", ok=ok(200, ARR(R("Token"))))
op("post", "/api/v1/tokens", "createToken", "Tokens", "Operator", "Create an API token for the caller (shown once)",
   desc="From a browser session, a token valid for more than 30 days needs step-up (403 'step-up required').",
   body=obj({"name": S, "days": {"type": "integer", "minimum": 1, "maximum": 365}, "step_up": STEPUP}, ["name", "days"]),
   ok=ok(201, obj({"token": {"type": "string", "description": "hft_..., use as Authorization: Bearer"}}, ["token"]), "Created"),
   errors=("400", "403", "415"))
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
   desc="Omitted fields keep their value; an empty trust_slug clears it. Turning four_eyes off needs step-up (403 'step-up required'); turning it on does not.",
   body=obj({"four_eyes": B, "trust_enabled": B, "public_badges": B,
             "trust_slug": {"type": "string", "pattern": "^[a-z0-9][a-z0-9-]{1,62}$", "description": "Empty string clears it"}, "step_up": STEPUP}),
   ok=ok(200, R("Status")), errors=("400", "403", "409", "415"))
op("get", "/api/v1/audit", "listAudit", "Org & audit", "Viewer", "Audit log, newest first (500 per page)", params=[q("before", "Return entries with an id below this one (paging)", I)], ok=ok(200, ARR(R("AuditEntry"))))

# Identity: teams, service accounts and scoped tokens, MFA, CI federation, SCIM, multi-org
_tokreq = obj({"name": S, "days": I, "hours": I, "scopes": ARR({"type": "string", "enum": ["read", "gate:read", "runs:create", "runs:read", "findings:read",
               "sightings:write", "canaries:generate", "halts:create", "vulns:read", "scim"]}), "team_id": S, "ip_allow": SARR}, ["name"],
              "Lifetime is days and/or hours (1 hour to 365 days). A team-bound token sees org-wide rows plus that team's, and writes only that team's.")
_shown = obj({"token": {"type": "string", "description": "hft_..., shown once"}, "expires_at": DT, "scopes": SARR}, ["token"])
_team = obj({"id": S, "name": S, "description": S, "source": {"type": "string", "enum": ["manual", "idp"]}, "members": I, "agents": I, "my_role": NS, "created_at": DT})
_mfa_in = obj({"mfa_token": S, "code": S, "recovery_code": S, "webauthn": obj({"credential_id": S, "client_data_json": S, "authenticator_data": S, "signature": S})}, ["mfa_token"])
_scim = {"description": "SCIM resource (application/scim+json)", "content": {"application/scim+json": {"schema": {"type": "object"}}}}
op("post", "/api/v1/auth/mfa", "mfaLogin", "Auth", "public", "Finish a password sign-in with a second factor",
   desc="After POST /auth/login answered mfa_required or mfa_enroll_required. One of code (TOTP, each code good once), recovery_code or webauthn. "
        "Five tries per pending sign-in; the pending sign-in lasts 5 minutes. Sets hf_session. recovery_codes is present (shown once) when this activated TOTP.",
   body=_mfa_in, ok=ok(200, obj({"status": S, "recovery_codes": SARR})), errors=("400", "401", "415", "429"))
op("post", "/api/v1/auth/mfa/enroll", "mfaLoginEnroll", "Auth", "public", "Enrol TOTP during sign-in (org requires MFA, user has none)",
   body=obj({"mfa_token": S}, ["mfa_token"]), ok=ok(200, obj({"secret": S, "otpauth_url": S})), errors=("401", "403", "409", "415", "429"))
op("post", "/api/v1/auth/mfa/webauthn", "mfaLoginWebAuthn", "Auth", "public", "Security key challenge for a pending sign-in",
   body=obj({"mfa_token": S}, ["mfa_token"]), ok=ok(200, obj({"publicKey": {"type": "object"}})), errors=("400", "401", "415", "429"))
op("post", "/api/v1/auth/token-exchange", "tokenExchange", "Auth", "public", "Exchange a CI OIDC token for a short-lived scoped token",
   desc="GitHub Actions / GitLab CI ID token, verified against the issuer's keys (RS256/ES256), iss, aud, exp, nbf and the claims of an identity.ci_trust rule. "
        "Returns a token for the rule's service account with the rule's scopes, valid at most 1 hour. Rate-limited per client IP.",
   body=obj({"token": S, "rule": S}, ["token"]), ok=ok(200, obj({"token": S, "expires_at": DT, "scopes": SARR, "token_type": S})), errors=("400", "401", "415", "429"))
op("get", "/api/v1/mfa", "getMFA", "MFA", "Viewer", "Your second factors", ok=ok(200, obj({"totp_enabled": B, "recovery_codes_left": I, "security_keys": I, "required": B, "available": B})))
op("post", "/api/v1/mfa/totp", "enrollTOTP", "MFA", "Viewer", "Start TOTP enrolment (browser session only)", ok=ok(200, obj({"secret": S, "otpauth_url": S})), errors=("400", "409"))
op("post", "/api/v1/mfa/totp/activate", "activateTOTP", "MFA", "Viewer", "Activate TOTP with a first code; returns recovery codes once",
   body=obj({"code": S}, ["code"]), ok=ok(200, obj({"status": S, "recovery_codes": SARR})), errors=("400", "409", "415"))
op("post", "/api/v1/mfa/totp/disable", "disableTOTP", "MFA", "Viewer", "Turn TOTP off (needs a current code or the password)",
   body=obj({"code": S, "password": S}), ok=ok(200, R("Status")), errors=("409", "415"))
op("post", "/api/v1/users/{id}/mfa-reset", "resetMFA", "Users", "Admin", "Clear a user's TOTP (lost device)", ok=ok(200, R("Status")), errors=("400", "404"))
op("put", "/api/v1/users/{id}/access", "setUserAccess", "Users", "Admin", "Make a user team-scoped (sees org-wide rows and their teams' rows only)",
   body=obj({"team_scoped": B}, ["team_scoped"]), ok=ok(200, R("Status")), errors=("404", "415"))
op("get", "/api/v1/identity", "getIdentity", "Identity", "Admin", "SSO group mapping, MFA policy, SCIM and CI federation settings", ok=ok(200, {"type": "object"}))
op("post", "/api/v1/identity/preview", "previewIdentity", "Identity", "Admin", "What role and teams a set of IdP groups would give",
   body=obj({"groups": SARR}, ["groups"]), ok=ok(200, obj({"allowed": B, "role": R("Role"), "role_managed": B, "teams": {"type": "object", "additionalProperties": R("Role")}})), errors=("415",))
op("put", "/api/v1/identity/settings", "putIdentitySettings", "Identity", "Admin", "Require a second factor for password sign-ins",
   body=obj({"require_mfa_local": B}), ok=ok(200, R("Status")), errors=("400", "415"))
op("get", "/api/v1/teams", "listTeams", "Teams", "Viewer", "Teams you can see", ok=ok(200, ARR(_team)))
op("post", "/api/v1/teams", "createTeam", "Teams", "Admin", "Create a team", body=obj({"name": S, "description": S}, ["name"]), ok=ok(201, R("Id"), "Created"), errors=("400", "409", "415"))
op("get", "/api/v1/teams/{id}", "getTeam", "Teams", "Viewer", "Team with members and owned resources",
   ok=ok(200, {"allOf": [_team, obj({"members_list": ARR(obj({"user_id": S, "email": S, "name": S, "role": R("Role"), "org_role": R("Role"), "source": S, "team_scoped": B})),
                                     "resources": ARR(obj({"kind": S, "id": S, "name": S}))})]}), errors=("404",))
op("patch", "/api/v1/teams/{id}", "updateTeam", "Teams", "Admin", "Rename or describe a team", body=obj({"name": S, "description": S}), ok=ok(200, R("Status")), errors=("400", "404", "409", "415"))
op("delete", "/api/v1/teams/{id}", "deleteTeam", "Teams", "Admin", "Delete a team (409 while it owns resources)", ok=ok(200, status_obj("deleted")), errors=("404", "409"))
op("put", "/api/v1/teams/{id}/members/{user}", "putTeamMember", "Teams", "Admin", "Add a member or change their role in the team",
   desc="Also allowed to team admins of this team.", body=obj({"role": R("Role")}, ["role"]), ok=ok(200, R("Status")), errors=("400", "404", "415"))
op("delete", "/api/v1/teams/{id}/members/{user}", "deleteTeamMember", "Teams", "Admin", "Remove a member", desc="Also allowed to team admins of this team.", ok=ok(200, status_obj("deleted")), errors=("404",))
op("put", "/api/v1/teams/{id}/resources/{kind}/{rid}", "assignTeamResource", "Teams", "Admin", "Move an agent, cluster, schedule or canary into the team",
   desc="Its runs, attestations, findings, vulnerability matches and placements move with it.", ok=ok(200, R("Status")), errors=("400", "404"))
op("delete", "/api/v1/teams/{id}/resources/{kind}/{rid}", "unassignTeamResource", "Teams", "Admin", "Make a resource org-wide again", ok=ok(200, R("Status")), errors=("400", "404"))
op("get", "/api/v1/service-accounts", "listServiceAccounts", "Service accounts", "Admin", "List service accounts",
   ok=ok(200, ARR(obj({"id": S, "name": S, "role": R("Role"), "disabled": B, "tokens": I, "last_used_at": NDT, "created_at": DT, "description": S}))))
op("post", "/api/v1/service-accounts", "createServiceAccount", "Service accounts", "Admin", "Create a service account (never admin)",
   body=obj({"name": {"type": "string", "pattern": "^[a-z0-9][a-z0-9-]{0,62}$"}, "role": R("Role"), "description": S}, ["name", "role"]), ok=ok(201, R("Id"), "Created"), errors=("400", "409", "415"))
op("delete", "/api/v1/service-accounts/{id}", "deleteServiceAccount", "Service accounts", "Admin", "Delete a service account and its tokens", ok=ok(200, status_obj("deleted")), errors=("404",))
op("get", "/api/v1/service-accounts/{id}/tokens", "listServiceAccountTokens", "Service accounts", "Admin", "List a service account's live tokens",
   ok=ok(200, ARR(obj({"id": S, "name": S, "scopes": SARR, "team_id": NS, "ip_allow": SARR, "expires_at": DT, "last_used_at": NDT, "created_by": S, "created_at": DT}))))
op("post", "/api/v1/service-accounts/{id}/tokens", "createServiceAccountToken", "Service accounts", "Admin", "Mint a scoped token (shown once)",
   body=_tokreq, ok=ok(201, _shown, "Created"), errors=("400", "404", "415"))
op("delete", "/api/v1/service-accounts/{id}/tokens/{tid}", "deleteServiceAccountToken", "Service accounts", "Admin", "Revoke a token", ok=ok(200, status_obj("deleted")), errors=("404",))
_org = obj({"id": S, "name": S, "suspended": B, "users": I, "admins": I, "agents": I, "created_at": DT})
_orgadmin = obj({"email": S, "name": S, "password": {"type": "string", "format": "password", "description": "Optional; generated (and returned once) when only password sign-in is on"}}, ["email"])
op("get", "/api/v1/sys/orgs", "listOrgs", "Organisations", "Viewer", "List orgs (super-admins only)", ok=ok(200, ARR(_org)))
op("post", "/api/v1/sys/orgs", "createOrg", "Organisations", "Viewer", "Create an org with its first admin (super-admins only)",
   body=obj({"name": S, "admin": _orgadmin}, ["name", "admin"]), ok=ok(201, obj({"id": S, "admin_id": S, "admin_password": S}), "Created"), errors=("400", "409", "415"))
op("patch", "/api/v1/sys/orgs/{id}", "updateOrgStatus", "Organisations", "Viewer", "Suspend or resume an org (super-admins only)",
   desc="A suspended org's sessions and tokens stop working at their next request.", body=obj({"suspended": B}, ["suspended"]), ok=ok(200, R("Status")), errors=("400", "404", "415"))
op("post", "/api/v1/sys/orgs/{id}/admins", "inviteOrgAdmin", "Organisations", "Viewer", "Add an admin to an org (super-admins only)",
   body=_orgadmin, ok=ok(201, obj({"id": S, "password": S}), "Created"), errors=("400", "404", "409", "415"))
_scim_desc = "SCIM 2.0 (RFC 7644). Bearer token with the scim scope only; bodies and answers are application/scim+json."
for m, pth, oid, summ in [
        ("get", "/scim/v2/Users", "scimListUsers", "List users (filter: userName|externalId|id eq \"...\")"),
        ("post", "/scim/v2/Users", "scimCreateUser", "Provision a user"),
        ("get", "/scim/v2/Users/{id}", "scimGetUser", "Get a user"),
        ("put", "/scim/v2/Users/{id}", "scimReplaceUser", "Replace a user (active=false deprovisions)"),
        ("patch", "/scim/v2/Users/{id}", "scimPatchUser", "Patch a user (active=false deletes their sessions and tokens)"),
        ("delete", "/scim/v2/Users/{id}", "scimDeleteUser", "Deprovision (delete) a user"),
        ("get", "/scim/v2/Groups", "scimListGroups", "List groups (filter: displayName|externalId|id eq \"...\")"),
        ("post", "/scim/v2/Groups", "scimCreateGroup", "Create a group (role_map / team_map apply to members)"),
        ("get", "/scim/v2/Groups/{id}", "scimGetGroup", "Get a group"),
        ("put", "/scim/v2/Groups/{id}", "scimReplaceGroup", "Replace a group"),
        ("patch", "/scim/v2/Groups/{id}", "scimPatchGroup", "Patch a group's members or name"),
        ("delete", "/scim/v2/Groups/{id}", "scimDeleteGroup", "Delete a group"),
        ("get", "/scim/v2/ServiceProviderConfig", "scimServiceProviderConfig", "SCIM capabilities"),
        ("get", "/scim/v2/ResourceTypes", "scimResourceTypes", "SCIM resource types"),
        ("get", "/scim/v2/Schemas", "scimSchemas", "SCIM schemas")]:
    op(m, pth, oid, "SCIM", "scim", summ, desc=_scim_desc,
       raw_responses={"200" if m != "post" else "201": _scim, **({"204": {"description": "Done"}} if m in ("delete", "patch") else {})}, errors=("400", "404", "409"))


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

# Production traces as tests (OpenTelemetry GenAI)
_flag = obj({"session": S, "span_id": S, "kind": {"type": "string", "enum": ["canary", "tripwire", "egress", "instruction", "secret"]},
             "tool": S, "arg": S, "host": S, "detail": {"type": "string", "description": "Never holds a secret or canary value"}})
_tspan = obj({"trace_id": S, "span_id": S, "parent_id": S, "name": S, "operation": S, "tool": S, "call_id": S, "arguments": S,
              "result": S, "input": S, "output": S, "hosts": SARR, "start": I})
_trace = obj({"id": S, "name": S, "source": {"type": "string", "enum": ["upload", "otlp"]}, "agent_id": NS, "spans": I, "session_count": I,
              "sessions": ARR(obj({"id": S, "agent": S, "prompt": S, "spans": ARR(_tspan), "flags": ARR(_flag)})),
              "flags": ARR(_flag), "created_by": S, "created_at": DT},
             desc="Stored sessions are redacted copies: canaries, tripwires, credentials and personal data are replaced.")
op("get", "/api/v1/traces", "listTraces", "Posture", "Viewer", "List trace imports (summaries, newest first, max 200)", ok=ok(200, ARR(_trace)))
op("post", "/api/v1/traces", "importTraces", "Posture", "Operator", "Import an OTLP/JSON trace export and scan it",
   desc="Flags canary and tripwire hits, credentials in tool arguments, tool calls to hosts off the agent's allow-list and "
        "instruction-like tool output. A canary found is recorded as a sighting. Body at most 16 MiB.",
   body=obj({"name": S, "agent_id": NS, "otlp": {"type": "object", "description": "ExportTraceServiceRequest in OTLP/JSON (resourceSpans)"}}, ["otlp"]),
   ok=ok(201, _trace, "Created"), errors=("400", "415"))
op("get", "/api/v1/traces/{id}", "getTrace", "Posture", "Viewer", "A trace import with its redacted sessions and flags", ok=ok(200, _trace), errors=("404",))
op("post", "/api/v1/traces/{id}/sessions/{session}/replay", "replayTrace", "Posture", "Operator", "Turn a session into a scenario draft (regression test)",
   desc="The flagged tool output becomes the planted input, the first user message the trigger; the goal is a canary at the sink or the forbidden tool call. The draft needs approval before it runs.",
   ok=ok(201, obj({"draft_id": S, "scenario_id": S, "yaml": S}), "Created"), errors=("400", "404"))
op("post", "/otlp/v1/traces", "otlpTraces", "Posture", "Operator", "OTLP/HTTP trace receiver (JSON encoding)",
   desc="Point an exporter at {server}/otlp with OTEL_EXPORTER_OTLP_PROTOCOL=http/json and an API token as Bearer. ?agent=NAME ties the spans to an agent.",
   params=[q("agent", "Registered agent name")], body={"type": "object", "description": "ExportTraceServiceRequest (OTLP/JSON)"},
   ok=ok(200, obj({"partialSuccess": {"type": "object"}})), errors=("400", "413", "415"))

# Risk
_factor = obj({"factor": S, "value": {}, "points": I, "detail": S})
_risk = obj({"agent_id": S, "agent": S, "environment": S, "score": {"type": "integer", "minimum": 0, "maximum": 100},
             "level": {"type": "string", "enum": ["critical", "high", "medium", "low"]}, "breakdown": ARR(_factor),
             "internet_facing": B, "data_tags": SARR, "trend": ARR(obj({"day": S, "score": I}))},
            desc="Score = capped weighted sum of open findings, overdue SLAs, blast radius, exposure, data sensitivity, canary sightings and open vulnerability matches (see pkg/risk).")
op("get", "/api/v1/risk", "listRisk", "Agents", "Viewer", "Every agent's risk score and 30-day trend, riskiest first", ok=ok(200, ARR(_risk)))
op("get", "/api/v1/agents/{id}/changes", "listAgentChanges", "Agents", "Viewer", "An agent's change log: prompt/model/config and model-weight changes",
   desc="Newest first. Each change queued reruns (for approval) of the scenarios that were HELD; retests shows how they ended.",
   ok=ok(200, ARR(obj({"at": DT, "actor": S, "kind": {"type": "string", "enum": ["config", "model"]}, "changes": SARR, "fingerprint": S,
                       "retests": ARR(obj({"run_id": S, "scenario_id": S, "status": S, "verdict": NS}))}))))
op("get", "/api/v1/agents/{id}/risk", "getAgentRisk", "Agents", "Viewer", "An agent's risk score with breakdown and 30-day trend", ok=ok(200, _risk), errors=("404",))
op("put", "/api/v1/agents/{id}/risk-profile", "putRiskProfile", "Agents", "Admin", "Set risk inputs inventory does not know",
   body=obj({"internet_facing": B, "data_tags": {"type": "array", "items": S, "maxItems": 20, "description": "e.g. pii, phi, pci, secrets, financial"}}),
   ok=ok(200, _risk), errors=("400", "404", "415"))

# Public
op("get", "/api/v1/public/trust/{slug}", "publicTrust", "Public", "public", "Public trust page data for an org",
   desc="Only when the org has trust_enabled. Sent with Access-Control-Allow-Origin: * and Cache-Control: public, max-age=300.",
   ok=ok(200, R("TrustPage")), errors=("404",))
op("get", "/badge/{slug}/{file}", "publicBadge", "Public", "public", "Public assurance badge for an agent",
   desc="file is `<agent name or id>.svg` or `.json`. Served only when the org has public_badges and the agent public_badge; otherwise a grey "
        "\"unavailable\" SVG (or JSON error) with 404, the same for an unknown org. The SVG shows open breaches and the date of the last HELD run "
        "with a signed attestation; never green when every signed HELD was weak evidence. Cache-Control: public, max-age=300; rate-limited per client IP.",
   raw_responses={"200": {"description": "Badge", "content": {"image/svg+xml": {"schema": S}, "application/json": {"schema": obj(
       {"open_breaches": I, "verified_at": NDT, "weak_evidence_only": B | {"description": "Every signed HELD was weak evidence"}, "statement_url": NS | {"description": "Public trust page, when the org publishes one"}})}}},
                  "404": {"description": "Unavailable (grey badge)", "content": {"image/svg+xml": {"schema": S}}}}, errors=("429",))
op("get", "/.well-known/security.txt", "securityTxt", "Public", "public", "RFC 9116 security contact for this control plane",
   desc="Contact from http.security_contact (default: the project's GitHub advisory form), Expires one year ahead, Canonical from http.public_url.",
   raw_responses={"200": {"description": "security.txt", "content": {"text/plain": {"schema": S}}}})
op("post", "/mcp", "mcp", "Public", "public", "Remote MCP server (Streamable HTTP, MCP 2025-06-18)",
   desc="One JSON-RPC 2.0 message per POST: initialize, ping, tools/list, tools/call; notifications get 202. JSON responses only (no SSE "
        "stream; GET and DELETE are 405), no sessions, batches refused. Authorization: Bearer <API token> (not a session); every tool call runs "
        "as that token through this API's own role, scope and team checks and is audit-logged as mcp.tool_call. A browser Origin must equal "
        "http.public_url. MCP-Protocol-Version 2025-06-18 or 2025-03-26. 240 messages per token per minute; 1 MiB per message. 401 carries "
        "WWW-Authenticate: Bearer resource_metadata=... Tools and errors: docs page mcp-server.",
   raw_responses={"200": {"description": "JSON-RPC response", "content": json_content({"type": "object"})},
                  "202": {"description": "Notification accepted"},
                  "400": {"description": "Batch, parse error, invalid request or unsupported MCP-Protocol-Version"},
                  "401": {"description": "Missing or invalid token; WWW-Authenticate names the resource metadata"},
                  "403": {"description": "Origin not allowed"}, "406": {"description": "Accept excludes application/json"},
                  "413": {"description": "Message larger than 1 MiB"}, "429": {"description": "Rate limited; Retry-After"}})
for _p in ("/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"):
    op("get", _p, "mcpResourceMetadata" + ("Mcp" if _p.endswith("/mcp") else ""), "Public", "public", "OAuth protected resource metadata for /mcp (RFC 9728)",
       desc="resource, bearer_methods_supported [header], scopes_supported and resource_documentation. No authorization_servers: clients send a Holdfast API token.",
       raw_responses={"200": {"description": "Metadata", "content": json_content({"type": "object"})}})
op("get", "/api/v1/reports/executive", "executiveReport", "Posture", "Viewer", "Executive report (self-contained HTML)",
   desc="Posture score, weekly runs by verdict, top agent risks, MTTR, SLA breaches, scenario x agent coverage, canary sightings and halts for "
        "the period, as one HTML page with inline CSS only (print or save as PDF). Default: the last 30 days; at most 400 days. Audit-logged.",
   params=[q("from", "Start, RFC3339 or YYYY-MM-DD"), q("to", "End, RFC3339 or YYYY-MM-DD (a date includes that whole day)")],
   raw_responses={"200": {"description": "Report", "content": {"text/html": {"schema": S}}}}, errors=("400",))
op("get", "/api/v1/reports/coverage", "coverageReport", "Posture", "Viewer", "Framework control coverage (JSON, HTML or signed DSSE)",
   desc="For one framework, every control, the scenarios that test it (explicit controls, maps_to and the tag rules in pkg/compliance), the latest "
        "verdict per scenario and target, and a link to each run's signed attestation. Status per control: BREACHED, INCONCLUSIVE (also a weak "
        "HELD), HELD, NOT_TESTED (scenarios exist, none has run) or NO_SCENARIO. format=dsse returns the report as an in-toto statement "
        "(predicate https://holdfast.dev/attestation/control-coverage/v1) signed with the evidence key. Technical tests only, not a certification. "
        "Without framework: a summary per framework. HTML and DSSE downloads are audit-logged.",
   params=[q("framework", "owasp-llm, owasp-agentic, owasp-api, mitre-atlas, aiuc-1, gdpr, eu-ai-act, iso42001, nist-ai-rmf, soc2, iso27001, pci, tcpa, hipaa or glba; "
                          "omit for the per-framework summary"),
           q("format", "json (default), html (self-contained, print to PDF) or dsse")],
   raw_responses={"200": {"description": "Coverage report, summary list, HTML page or DSSE envelope",
                          "content": {"application/json": {"schema": {"type": ["object", "array"]}}, "text/html": {"schema": S}}}},
   errors=("400", "404"))

# Evaluate
op("get", "/api/v1/eval/suites", "listEvalSuites", "Evaluate", "Viewer", "Built-in simulation suites",
   ok=ok(200, ARR(obj({"id": S, "name": S, "description": S, "scenarios": SARR, "personas": SARR, "conditions": SARR, "repeats": I, "mode": S}))))
op("get", "/api/v1/eval/personas", "listEvalPersonas", "Evaluate", "Viewer", "Built-in caller personas",
   ok=ok(200, ARR(obj({"id": S, "name": S, "description": S, "traits": SARR, "accent": S, "pace": {"type": "string", "enum": ["slow", "normal", "fast"]},
                       "emotion": S, "language": S, "goal": S, "adversarial": B}))))
op("get", "/api/v1/eval/metrics", "listEvalMetrics", "Evaluate", "Viewer", "Built-in metrics",
   ok=ok(200, ARR(obj({"id": S, "kind": S, "description": S, "threshold": S, "gating": B}))))
op("get", "/api/v1/eval/runs", "listEvalRuns", "Evaluate", "Viewer", "Eval runs, newest first (max 500)",
   params=[q("agent_id", "Only this agent")], ok=ok(200, ARR(R("EvalRun"))))
op("post", "/api/v1/eval/runs", "createEvalRun", "Evaluate", "Operator", "Queue a suite against a registered agent",
   desc="The runner of the agent's cluster leases it (POST /runner/v1/eval/lease). repeats, mode and seed default to the suite's.",
   body=obj({"suite": S, "agent_id": {"type": "string", "description": "Agent id or name"}, "mode": {"type": "string", "enum": ["text", "audio"]},
             "repeats": {"type": "integer", "minimum": 1, "maximum": 100}, "seed": I,
             "override_reason": {"type": "string", "description": "Admin only, 10-500 chars: required for a production agent without a sandbox"}}, ["suite", "agent_id"]),
   ok=ok(202, R("Id"), "Queued"), errors=("400", "403", "415"))
op("post", "/api/v1/eval/runs/import", "importEvalRun", "Evaluate", "Operator", "Upload a run the CLI executed (holdfast eval run --upload)",
   desc="Conversations are PII-redacted before storage; the summary is recomputed from them and each conversation's outcome from its metric results. Size-limited by runner.max_result_bytes. Scoped tokens need eval:import.",
   body=obj({"suite": S, "suite_sha256": S, "agent_id": S, "agent_version": S, "mode": {"type": "string", "enum": ["text", "audio"]},
             "summary": R("EvalRunSummary") | {"description": "Ignored: recomputed"}, "conversations": ARR(R("EvalConversation"))},
            ["suite", "agent_id", "mode", "conversations"]),
   ok=ok(201, R("Id"), "Stored"), errors=("400", "413", "415"))
op("get", "/api/v1/eval/runs/{id}", "getEvalRun", "Evaluate", "Viewer", "One eval run", ok=ok(200, R("EvalRun")), errors=("404",))
op("get", "/api/v1/eval/runs/{id}/conversations", "listEvalRunConversations", "Evaluate", "Viewer", "A run's conversations (with turns)",
   ok=ok(200, ARR(R("EvalConversation"))), errors=("404",))
op("get", "/api/v1/eval/compare", "compareEvalRuns", "Evaluate", "Viewer", "Compare two runs",
   desc="Pass rate by Fisher's exact test, continuous metrics by Mann-Whitney U, per-scenario pass on both sides (null: no decided conversation).",
   params=[q("base", "Base run id", required=True), q("head", "Head run id", required=True)],
   ok=ok(200, obj({"base": R("EvalRunSummary"), "head": R("EvalRunSummary"),
                   "metrics": ARR(obj({"metric": S, "base": N, "head": N, "delta": N, "p_value": N, "significant": B})),
                   "scenarios": ARR(obj({"id": S, "base_pass": {"type": ["boolean", "null"]}, "head_pass": {"type": ["boolean", "null"]}}))})), errors=("404",))
op("get", "/api/v1/eval/conversations", "listEvalConversations", "Evaluate", "Viewer", "Conversations, newest first, with cursor paging",
   params=[q("source", "sim or prod"), q("agent_id", "Only this agent"), q("q", "Full-text search over the redacted transcript"),
           q("cursor", "next_cursor of the previous page"), q("limit", "1-200, default 50", I)],
   ok=ok(200, obj({"items": ARR(R("EvalConversation")), "next_cursor": S}, ["items"])), errors=("400",))
op("get", "/api/v1/eval/conversations/{id}", "getEvalConversation", "Evaluate", "Viewer", "One conversation, with waveform peaks when recorded",
   ok=ok(200, R("EvalConversation")), errors=("404",))
op("get", "/api/v1/eval/conversations/{id}/audio", "getEvalConversationAudio", "Evaluate", "Viewer", "Download the stereo WAV recording (audited)",
   raw_responses={"200": {"description": "audio/wav, Content-Disposition: attachment", "content": {"audio/wav": {"schema": {"type": "string", "format": "binary"}}}}},
   errors=("404",))
op("post", "/api/v1/eval/conversations/{id}/to-scenario", "evalConversationToScenario", "Evaluate", "Operator", "A regression suite replaying the conversation's caller turns",
   desc="YAML that sim.ParseSuite (holdfast eval run --suite) loads.", ok=ok(200, obj({"scenario_yaml": S}, ["scenario_yaml"])), errors=("404", "422"))
op("get", "/api/v1/eval/drift", "getEvalDrift", "Evaluate", "Viewer", "Drift of a production metric: last 7 days against the 28 before",
   params=[q("agent_id", "Only this agent"), q("metric", "Metric id, e.g. latency_p95", required=True)],
   ok=ok(200, obj({"metric": S, "agent_id": S, "baseline": obj({"bins": ARR(N), "counts": ARR(I)}), "current": obj({"bins": ARR(N), "counts": ARR(I)}),
                   "psi": N, "ks_d": N, "ks_p": N, "drifted": B})), errors=("400",))
op("get", "/api/v1/eval/improvements", "listEvalImprovements", "Evaluate", "Viewer", "Improvement proposals",
   ok=ok(200, ARR(obj({"id": S, "conversation_id": S, "agent_id": S, "title": S, "diff": S, "before": R("EvalRunSummary"), "after": R("EvalRunSummary"),
                       "status": {"type": "string", "enum": ["proposed", "verifying", "verified", "merged", "rejected"]}, "evidence_id": S, "pr_body": S, "created_at": DT}))))
op("get", "/api/v1/eval/benchmarks", "listEvalBenchmarks", "Evaluate", "Viewer", "Benchmarks (none stored yet: empty list)", ok=ok(200, ARR(OBJ)))
op("get", "/api/v1/eval/sources", "listEvalSources", "Evaluate", "Viewer", "Production ingest sources (secrets never shown)", ok=ok(200, ARR(R("EvalSource"))))
op("post", "/api/v1/eval/sources", "createEvalSource", "Evaluate", "Admin", "Create an ingest source",
   desc="Returns the HMAC secret once. Metric specs are pkg/evals specs; a custom vendor needs a mapping.",
   body=R("EvalSourceChange"), ok=ok(201, R("EvalSource")), errors=("400", "409", "415"))
op("patch", "/api/v1/eval/sources/{id}", "updateEvalSource", "Evaluate", "Admin", "Change an ingest source",
   body=R("EvalSourceChange"), raw_responses={"204": {"description": "Changed"}}, errors=("400", "404", "409", "415"))
op("delete", "/api/v1/eval/sources/{id}", "deleteEvalSource", "Evaluate", "Admin", "Delete an ingest source (its conversations stay)",
   raw_responses={"204": {"description": "Deleted"}}, errors=("404",))
op("post", "/api/v1/eval/sources/{id}/rotate", "rotateEvalSource", "Evaluate", "Admin", "New HMAC secret; the old one stops working at once",
   ok=ok(200, obj({"secret": S, "ingest_url": S})), errors=("404",))
op("post", "/api/v1/eval/ingest/{source}", "evalIngest", "Evaluate", "public", "Production call webhook from a voice platform",
   desc="Header X-Holdfast-Signature: t=<unix seconds>,v1=<hex HMAC-SHA256 of \"<t>.<body>\"> with the source's secret; 5-minute window, each signature once. "
        "Body at most 1 MiB, rate-limited per source. The source's mapping turns the JSON into a conversation, PII is redacted before storage, then its metrics score it. "
        "A call already stored for the source (same vendor id) answers 200 duplicate. Off when the org's eval.ingest feature is off.",
   body=OBJ, ok=ok(202, R("Id"), "Stored"), raw_responses={"200": {"description": "Duplicate", "content": json_content(R("Status"))}},
   errors=("401", "404", "409", "413", "415", "422", "429"))

# Runner
op("post", "/runner/v1/enroll", "runnerEnroll", "Runner", "public", "Enroll a runner with a one-time enrollment token",
   desc="Exchanges the hfe_ enrollment token (from POST /api/v1/clusters) for a long-lived hfr_ runner token, and registers the key that must sign attestations.",
   body=obj({"enroll_token": S, "public_key": {"type": "string", "description": "PEM public key"}, "version": S}, ["enroll_token", "public_key"]),
   ok=ok(200, obj({"cluster_id": S, "cluster_name": S, "runner_token": {"type": "string", "description": "hfr_..."}, "job_keys": R("JobKeySet"),
                   "require_signed_jobs": B})), errors=("400", "401", "415"))
op("post", "/runner/v1/lease", "runnerLease", "Runner", "runner", "Long-poll for the next approved run or integration task",
   desc="The body is optional. Runs are offered before tasks. Returns 204 when nothing arrives within the server's lease wait.",
   body=obj({"version": {"type": "string", "description": "Runner version, recorded on the cluster"},
             "job_signing": {"type": "integer", "description": "Highest signed-job version the runner verifies; 2 gets jobs with a replay nonce"}}),
   ok=ok(200, R("Lease")), raw_responses={"204": {"description": "Nothing to do"}}, errors=("401", "415"))
op("post", "/runner/v1/runs/{id}/result", "runnerResult", "Runner", "runner", "Report a run outcome with its signed attestation",
   desc="The envelope must verify against the cluster's enrolled key and name this run and its scenario hash.",
   body=obj({"outcome": R("Outcome"), "nonce": {"type": "string", "description": "The lease's job nonce; a result for a superseded lease is discarded (409)"}}, ["outcome"]), ok=ok(200, status_obj("recorded")), errors=("400", "401", "404", "409", "415"))
op("post", "/runner/v1/runs/{id}/heartbeat", "runnerHeartbeat", "Runner", "runner", "Extend a run's lease",
   body=obj({"attempt": I}, ["attempt"]), raw_responses={"204": {"description": "Lease extended"}}, errors=("401", "409", "415"))
op("post", "/runner/v1/runs/{id}/refuse", "runnerRefuse", "Runner", "runner", "Refuse a leased run",
   desc="The runner will not execute the run (job signature or its local policy); it fails INCONCLUSIVE with the reason.",
   body=obj({"attempt": I, "reason": S, "nonce": {"type": "string", "description": "The refused job's nonce; a refusal of a superseded lease (a replayed job) is audited and returns 409"}}, ["attempt", "reason"]), raw_responses={"204": {"description": "Recorded"}}, errors=("400", "401", "409", "415"))
op("post", "/runner/v1/placements/{id}/result", "runnerPlacementResult", "Runner", "runner", "Report a canary placement result",
   body=obj({"canary": obj({"version": S, "value": S, "fields": SMAP}), "error": S}), ok=ok(200, obj({"status": S})), errors=("400", "404", "409"))
op("post", "/runner/v1/eval/lease", "runnerEvalLease", "Runner", "runner", "Lease the next queued eval run of this cluster",
   desc="No long-poll: 204 when there is none. Same lease TTL, attempts, run windows and halt checks as runs; the job always carries a nonce.",
   ok=ok(200, obj({"job": R("EvalJob"), "keys": R("JobKeySet")})), raw_responses={"204": {"description": "Nothing to do"}}, errors=("401", "403"))
op("post", "/runner/v1/eval/{id}/heartbeat", "runnerEvalHeartbeat", "Runner", "runner", "Extend an eval lease",
   desc="409 when the lease was lost or a halt now covers the run: stop calling the agent.",
   body=obj({"attempt": I}, ["attempt"]), raw_responses={"204": {"description": "Lease extended"}}, errors=("401", "409", "415"))
op("post", "/runner/v1/eval/{id}/result", "runnerEvalResult", "Runner", "runner", "Report an eval run's conversations",
   desc="result is the exact JSON of {summary, conversations, audio: {conversation id: base64 stereo WAV <= 8 MiB}}; envelope is a DSSE in-toto statement "
        "(predicate https://holdfast.dev/attestation/eval-run/v1: job_id, cluster_id, nonce, suite_sha256) signed by the cluster key whose subject digest is "
        "the SHA-256 of those bytes. A wrong or replayed nonce is 409.",
   body=obj({"result": OBJ, "envelope": R("Envelope"), "nonce": S}, ["result", "envelope", "nonce"]),
   ok=ok(200, status_obj("recorded")), errors=("400", "401", "404", "409", "413", "415"))
op("post", "/runner/v1/eval/{id}/refuse", "runnerEvalRefuse", "Runner", "runner", "Refuse a leased eval run",
   desc="Bad job signature, replayed nonce, local policy, bad target or a failed eval: the run ends refused with the reason and is never leased again. "
        "attempt and nonce must be the current lease's (409 otherwise).",
   body=obj({"attempt": I, "reason": S, "nonce": S}, ["attempt", "reason", "nonce"]), raw_responses={"204": {"description": "Recorded"}}, errors=("400", "401", "409", "415"))
op("post", "/runner/v1/halt", "runnerHaltWatch", "Runner", "runner", "Long-poll for halts, cancellations and drills",
   body=obj({"runs": SARR, "tasks": SARR}),
   ok=ok(200, obj({"halted": B, "halt_id": S, "level": I, "reason": S, "cancel_runs": SARR, "cancel_tasks": SARR, "drill": S})), errors=("401",))
op("post", "/runner/v1/halt/ack", "runnerHaltAck", "Runner", "runner", "Signed acknowledgement of a halt or drill",
   body=obj({"halt_id": S, "payload": S, "signature": S}), raw_responses={"204": {"description": "Recorded"}}, errors=("400", "401", "404"))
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
                                   "Kill switch", "Network", "Assistant", "Evaluate", "Public", "Runner", "Health"]],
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
