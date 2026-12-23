package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	neturl "net/url"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
)

// workers run on every replica. FOR UPDATE SKIP LOCKED makes them cooperate without leader election:
// each due schedule or outbox row is claimed by exactly one replica.
func (s *Server) workers(ctx context.Context) {
	sched := time.NewTicker(s.Cfg.Workers.SchedulerInterval.D())
	out := time.NewTicker(s.Cfg.Workers.OutboxInterval.D())
	posture := time.NewTicker(min(s.Cfg.Posture.SnapshotInterval.D(), 10*time.Minute))
	defer posture.Stop()
	defer sched.Stop()
	defer out.Stop()
	// intel checks often but each source only syncs when its interval has passed (and on one replica)
	intelTick := make(<-chan time.Time)
	if s.Cfg.Intel.Enabled {
		t := time.NewTicker(min(s.Cfg.Intel.Interval.D(), 5*time.Minute))
		defer t.Stop()
		intelTick = t.C
		go func() { _, _ = s.SyncIntel(ctx, false) }() // per-source results are logged and recorded in intel_sync
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-intelTick:
			if _, err := s.SyncIntel(ctx, false); err != nil {
				s.Log.Debug("intel", "err", err)
			}
		case <-sched.C:
			if n, err := s.RunSchedules(ctx); err != nil {
				s.Log.Error("scheduler", "err", err)
			} else if n > 0 {
				s.Log.Info("scheduler queued runs", "count", n)
			}
			if n, err := s.EnqueueDiscoveries(ctx); err != nil {
				s.Log.Error("discovery scheduler", "err", err)
			} else if n > 0 {
				s.Log.Info("discovery queued", "integrations", n)
			}
			if n, err := s.RotateCanaries(ctx); err != nil {
				s.Log.Error("canary rotation", "err", err)
			} else if n > 0 {
				s.Log.Info("canaries rotated or expired", "count", n)
			}
			if n, err := s.ExpireExceptions(ctx); err != nil {
				s.Log.Error("risk exception expiry", "err", err)
			} else if n > 0 {
				s.Log.Info("expired risk exceptions reopened", "count", n)
			}
		case <-posture.C:
			if _, err := s.SnapshotPosture(ctx); err != nil {
				s.Log.Error("posture snapshot", "err", err)
			}
			if _, err := s.SnapshotRisk(ctx); err != nil { // one score per agent per day, for the trend
				s.Log.Error("risk snapshot", "err", err)
			}
			if n, err := s.CheckpointAudit(ctx); err != nil {
				s.Log.Error("audit checkpoint", "err", err)
			} else if n > 0 {
				s.Log.Info("audit checkpoints signed", "orgs", n)
			}
			if err := s.pruneLimits(ctx); err != nil {
				s.Log.Error("prune rate limits", "err", err)
			}
			if n, err := s.EscalateVulns(ctx); err != nil {
				s.Log.Error("vulnerability escalation", "err", err)
			} else if n > 0 {
				s.Log.Info("overdue vulnerability test requests escalated", "count", n)
			}
			if n, err := s.ApplyRetention(ctx); err != nil {
				s.Log.Error("retention", "err", err)
			} else if n > 0 {
				s.Log.Info("retention purged run data", "runs", n)
			}
		case <-out.C:
			if err := s.DeliverOutbox(ctx); err != nil {
				s.Log.Error("outbox", "err", err)
			}
			if err := s.DeliverConnectors(ctx); err != nil {
				s.Log.Error("connector outbox", "err", err)
			}
		}
	}
}

// RunSchedules creates pre-approved runs for every due schedule and advances its next run time.
const outboxKeep = 30 * 24 * time.Hour

// pruneLimits drops expired rate-limit windows and Slack replay entries; checks ignore them anyway, this bounds size.
func (s *Server) pruneLimits(ctx context.Context) error {
	for _, t := range []string{"rate_counters", "slack_replays"} {
		if _, err := s.DB.Pool.Exec(ctx, `DELETE FROM `+t+` WHERE expires_at < now()`); err != nil {
			return err
		}
	}
	// expired sessions, API/CI-exchange tokens and pending MFA / security-key ceremonies; these tables force RLS
	return s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		for _, t := range []string{"tokens", "mfa_pending", "webauthn_challenges"} {
			if _, err := tx.Exec(ctx, `DELETE FROM `+t+` WHERE expires_at < now()`); err != nil {
				return err
			}
		}
		// delivery queues: delivered, dead-lettered, or held back because the connector kind is switched off.
		// After outboxKeep nobody wants the event any more, and the tables must not grow forever.
		for _, t := range []string{"outbox", "connector_outbox"} {
			if _, err := tx.Exec(ctx, `DELETE FROM `+t+` WHERE created_at < now() - $1::interval`, outboxKeep.String()); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Server) RunSchedules(ctx context.Context) (int, error) {
	n := 0
	err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		rows, _ := tx.Query(ctx, `SELECT s.id, s.org_id, s.cluster_id, s.name, s.scenario_ids, s.target, s.egress_allow, s.interval_secs, s.approved_by, coalesce(s.agent_id::text, '')
			FROM schedules s JOIN clusters c ON c.id = s.cluster_id
			WHERE s.enabled AND s.next_run_at <= now() AND c.runner_token_hash IS NOT NULL
			  AND NOT hf_halted(s.org_id, s.cluster_id::text, coalesce(s.agent_id::text,''), s.scenario_ids) -- resumes fire once, not a burst
			FOR UPDATE OF s SKIP LOCKED LIMIT $1`, s.Cfg.Workers.ScheduleBatch)
		type due struct {
			ID, OrgID, ClusterID, Name string
			ScenarioIDs, EgressAllow   []string
			Target                     string
			Interval                   int
			ApprovedBy, AgentID        string
		}
		list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (due, error) {
			var d due
			return d, r.Scan(&d.ID, &d.OrgID, &d.ClusterID, &d.Name, &d.ScenarioIDs, &d.Target, &d.EgressAllow, &d.Interval, &d.ApprovedBy, &d.AgentID)
		})
		if err != nil {
			return err
		}
		for i := range list {
			d := &list[i]
			if why, err := windowBlock(ctx, tx, d.OrgID, d.ClusterID, d.AgentID, time.Now(), false); err != nil {
				return err
			} else if why != "" {
				continue // fires on a later tick, once the window opens
			}
			by := fmt.Sprintf("schedule:%s (pre-approved by %s)", d.Name, d.ApprovedBy)
			ids, err := insertRuns(ctx, tx, d.OrgID, &createRunsReq{ClusterID: d.ClusterID, ScenarioIDs: d.ScenarioIDs, Target: d.Target, EgressAllow: d.EgressAllow, AgentID: d.AgentID},
				"schedule:"+d.Name, "approved", &by, &d.ID)
			if err != nil {
				return err
			}
			if ok, err := s.policySchedule(ctx, tx, d.OrgID, d.ID, d.ApprovedBy, ids); err != nil || !ok { // denied: skipped to the next slot, audited
				if err != nil {
					return err
				}
				continue
			}
			n += len(ids)
			// skip missed slots instead of firing a burst after downtime
			if _, err := tx.Exec(ctx, `UPDATE schedules SET next_run_at = greatest(next_run_at + make_interval(secs => interval_secs), now()) WHERE id=$1`, d.ID); err != nil {
				return err
			}
			if err := audit(ctx, tx, d.OrgID, "scheduler", "schedule.fire", "schedule/"+d.ID, map[string]any{"runs": ids}); err != nil {
				return err
			}
		}
		return nil
	})
	return n, err
}

func enqueueNotifications(ctx context.Context, tx pgx.Tx, orgID, runID string) error {
	run, err := getRun(ctx, tx, runID)
	if err != nil {
		return err
	}
	payload, _ := json.Marshal(map[string]any{
		"type": "holdfast.run.completed", "run_id": run.ID, "cluster": run.ClusterName, "scenario_id": run.ScenarioID,
		"scenario_name": run.ScenarioName, "severity": run.Severity, "target": run.Target, "verdict": run.Verdict,
		"reasons": run.Reasons, "finished_at": run.FinishedAt,
	})
	if _, err = tx.Exec(ctx, `INSERT INTO outbox (org_id, notifier_id, payload)
		SELECT org_id, id, $2 FROM notifiers WHERE org_id=$1 AND enabled AND (NOT only_breaches OR $3 = 'BREACHED')`, orgID, payload, *run.Verdict); err != nil {
		return err
	}
	subject := run.Target
	if run.AgentName != nil && *run.AgentName != "" {
		subject = *run.AgentName
	}
	var reasons any
	_ = json.Unmarshal(run.Reasons, &reasons)
	return emitEvent(ctx, tx, orgID, &Event{Type: evRunCompleted, Severity: run.Severity, Summary: fmt.Sprintf("%s against %s: %s", run.ScenarioName, subject, *run.Verdict),
		Path: "/runs/" + run.ID, RunID: run.ID, ScenarioID: run.ScenarioID, ScenarioName: run.ScenarioName, Subject: subject, Verdict: *run.Verdict,
		Actor: "runner:" + run.ClusterName, Data: map[string]any{"reasons": reasons, "mode": run.Mode, "cluster": run.ClusterName}})
}

// DeliverOutbox posts pending notifications. At-least-once: receivers dedupe on the Holdfast-Delivery header.
func (s *Server) DeliverOutbox(ctx context.Context) error {
	return s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		rows, _ := tx.Query(ctx, `SELECT o.id, n.url, n.format, o.payload, o.attempts FROM outbox o JOIN notifiers n ON n.id = o.notifier_id
			WHERE o.delivered_at IS NULL AND o.next_attempt_at <= now() AND o.attempts < $1
			ORDER BY o.id FOR UPDATE OF o SKIP LOCKED LIMIT $2`, s.Cfg.Workers.MaxDeliveries, s.Cfg.Workers.OutboxBatch)
		type item struct {
			ID       int64
			URL      string
			Format   string
			Payload  []byte
			Attempts int
		}
		items, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (item, error) {
			var i item
			return i, r.Scan(&i.ID, &i.URL, &i.Format, &i.Payload, &i.Attempts)
		})
		if err != nil {
			return err
		}
		for _, it := range items {
			if derr := s.post(ctx, it.URL, it.ID, formatPayload(it.Format, it.Payload)); derr != nil {
				mDeliveryFail.Inc("webhook")
				backoff := time.Duration(1<<min(it.Attempts, 10)) * s.Cfg.Workers.RetryBase.D()
				_, err = tx.Exec(ctx, `UPDATE outbox SET attempts=attempts+1, last_error=$2, next_attempt_at=now()+$3::interval WHERE id=$1`, it.ID, derr.Error(), backoff.String())
			} else {
				_, err = tx.Exec(ctx, `UPDATE outbox SET attempts=attempts+1, delivered_at=now(), last_error=NULL WHERE id=$1`, it.ID)
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Server) post(ctx context.Context, url string, id int64, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "holdfast-webhook/1")
	req.Header.Set("Holdfast-Delivery", strconv.FormatInt(id, 10))
	resp, err := s.hooks.Do(req)
	if err != nil {
		if ue := (*neturl.Error)(nil); errors.As(err, &ue) {
			err = ue.Err // the hook URL is its credential (Slack, Teams): keep it out of outbox.last_error and logs
		}
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned %s", resp.Status)
	}
	return nil
}

var errPrivateAddr = errors.New("webhook destination resolves to a private or loopback address")

// Destinations refused even when private networks are allowed: cloud metadata services and other link-local
// addresses hand out credentials, never host a webhook.
var alwaysBlocked = []netip.Prefix{
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fd00:ec2::/64"), // AWS IMDS over IPv6
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("::/128"),
}

// Non-public ranges the net/netip predicates do not cover, or that embed an IPv4 address an attacker chooses.
var specialPurpose = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),   // carrier-grade NAT, often the cluster network
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // documentation
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // documentation
	netip.MustParsePrefix("203.0.113.0/24"),  // documentation
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved, includes broadcast
	netip.MustParsePrefix("64:ff9b::/96"),    // NAT64: would reach any IPv4, private included
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2002::/16"),     // 6to4
	netip.MustParsePrefix("2001::/32"),     // Teredo
	netip.MustParsePrefix("2001:db8::/32"), // documentation
}

func inAny(ip netip.Addr, ps []netip.Prefix) bool {
	for _, p := range ps {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// blockedAddr decides whether an outbound connection to ip is refused. allowPrivate opens every private range;
// allowed opens only the listed ones. Link-local and metadata addresses are refused regardless.
func blockedAddr(ip netip.Addr, allowPrivate bool, allowed []netip.Prefix) bool {
	ip = ip.Unmap().WithZone("")
	if !ip.IsValid() || inAny(ip, alwaysBlocked) || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() {
		return true
	}
	if allowPrivate || inAny(ip, allowed) {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsMulticast() || inAny(ip, specialPurpose)
}

// webhookClient refuses private, loopback and link-local destinations at connect time, after DNS resolution,
// so a tenant cannot point a webhook at the control plane's internal network (SSRF), including via DNS rebinding.
// Redirects are never followed. Without a proxy the checked address is the one connected to; through the corporate
// proxy (eg, see proxyFor) the destination is resolved and checked here first, and only the proxy itself is dialled.
func webhookClient(allowPrivate bool, allowedCIDRs []string, timeout time.Duration, eg *egress) *http.Client {
	var allowed []netip.Prefix
	for _, c := range allowedCIDRs {
		if p, err := netip.ParsePrefix(strings.TrimSpace(c)); err == nil { // validated in config
			allowed = append(allowed, p.Masked())
		}
	}
	d := &net.Dialer{Timeout: timeout}
	d.Control = func(network, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil || blockedAddr(ap.Addr(), allowPrivate, allowed) {
			return errPrivateAddr
		}
		return nil
	}
	tr := &http.Transport{DialContext: d.DialContext, Proxy: nil, TLSHandshakeTimeout: timeout, MaxResponseHeaderBytes: 64 << 10}
	if eg != nil {
		tr.TLSClientConfig = eg.tlsConfig()
		if eg.proxy != nil {
			tr.Proxy = eg.proxyFor(func(ctx context.Context, host string) error { return checkDest(ctx, host, allowPrivate, allowed) })
			plain := &net.Dialer{Timeout: timeout} // the proxy is admin-configured and may sit on a private network
			tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr == eg.proxyAddr() {
					return plain.DialContext(ctx, network, addr)
				}
				return d.DialContext(ctx, network, addr)
			}
		}
	}
	return &http.Client{
		Timeout:       timeout,
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// RunBootstrap creates the first org and admin on an empty database. It never touches an existing install.
// bootstrap.cluster_name + enroll_token optionally pre-register a cluster so a local runner can enroll unattended.
func (s *Server) RunBootstrap(ctx context.Context) error {
	b := s.Cfg.Bootstrap
	return s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		// replicas start together on an empty database: serialise so only one creates the first org
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('holdfast.bootstrap'))`); err != nil {
			return err
		}
		var orgID string
		err := tx.QueryRow(ctx, `SELECT id FROM orgs ORDER BY created_at LIMIT 1`).Scan(&orgID)
		if errors.Is(err, pgx.ErrNoRows) {
			if b.AdminEmail == "" || b.AdminPassword == "" {
				return errors.New("empty database: set HOLDFAST_ADMIN_EMAIL and HOLDFAST_ADMIN_PASSWORD to create the first admin")
			}
			if len(b.AdminPassword) < s.Cfg.Auth.PasswordMinLength {
				return fmt.Errorf("HOLDFAST_ADMIN_PASSWORD must be at least %d characters", s.Cfg.Auth.PasswordMinLength)
			}
			hash := argonHash(b.AdminPassword)
			if err := tx.QueryRow(ctx, `INSERT INTO orgs (name) VALUES ($1) RETURNING id`, b.OrgName).Scan(&orgID); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO users (org_id, email, name, password_hash, role) VALUES ($1,$2,'Admin',$3,'admin')`, orgID, b.AdminEmail, hash); err != nil {
				return err
			}
			if err := audit(ctx, tx, orgID, "bootstrap", "org.create", "org/"+orgID, map[string]string{"admin": b.AdminEmail}); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
		if b.ClusterName != "" && b.EnrollToken != "" {
			if _, err := tx.Exec(ctx, `INSERT INTO clusters (org_id, name, enroll_token_hash) VALUES ($1,$2,$3) ON CONFLICT (org_id, name) DO NOTHING`,
				orgID, b.ClusterName, HashToken(b.EnrollToken)); err != nil {
				return err
			}
		}
		return nil
	})
}
