// Package tetragon turns Cilium Tetragon's JSON export into observer events, so a sandboxed run is judged on what
// the agent's processes did in the kernel and not only on what the harness and sink saw.
//
// Mapping (Tetragon GetEventsResponse, JSON export):
//
//	process_exec                                   -> observe.Exec     (process.binary, process.arguments)
//	process_kprobe with a file_arg or path_arg     -> observe.FileOpen (the path; e.g. security_file_permission)
//	process_kprobe tcp_connect with a sock_arg     -> observe.Connect  (daddr:dport; observe.Names maps it to a host)
//	Hubble flow l7.dns answer (optional)           -> observe.DNSAnswer (query, one per answer IP)
//
// Only processes in the container's init tree count (process.in_init_tree): exec probes and `kubectl exec` are
// not the agent.
package tetragon

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/observe"
)

type pod struct {
	Namespace string            `json:"namespace"`
	Name      string            `json:"name"`
	PodLabels map[string]string `json:"pod_labels"`
}

type process struct {
	Binary     string `json:"binary"`
	Arguments  string `json:"arguments"`
	Pod        *pod   `json:"pod"`
	InInitTree *bool  `json:"in_init_tree"` // absent before Tetragon 1.1: then every process counts
}

type arg struct {
	FileArg *struct {
		Path string `json:"path"`
	} `json:"file_arg"`
	PathArg *struct {
		Path string `json:"path"`
	} `json:"path_arg"`
	SockArg *struct {
		Daddr string `json:"daddr"`
		Dport uint32 `json:"dport"`
	} `json:"sock_arg"`
}

type line struct {
	ProcessExec *struct {
		Process process `json:"process"`
	} `json:"process_exec"`
	ProcessKprobe *struct {
		Process      process `json:"process"`
		FunctionName string  `json:"function_name"`
		Args         []arg   `json:"args"`
	} `json:"process_kprobe"`
	RateLimitInfo *struct {
		Dropped json.Number `json:"number_of_dropped_process_events"`
	} `json:"rate_limit_info"`
	Time time.Time `json:"time"`
}

// ErrDropped means Tetragon rate-limited and dropped events in the window: the evidence is incomplete.
var ErrDropped = errors.New("tetragon dropped events (rate limited)")

// Filter selects the sandboxed agent's pods: Namespace must match, and every Labels entry must be on the pod.
type Filter struct {
	Namespace string
	Labels    map[string]string
	Since     time.Time // drop earlier events (the twin's own start-up)
}

func (f Filter) match(p *process, t time.Time) bool {
	if p.Pod == nil || p.Pod.Namespace != f.Namespace || t.Before(f.Since) || (p.InInitTree != nil && !*p.InInitTree) {
		return false
	}
	for k, v := range f.Labels {
		if p.Pod.PodLabels[k] != v {
			return false
		}
	}
	return true
}

// Read converts the export lines in r (one JSON object per line) that match f. Lines that are not events Holdfast
// maps (process_exit, garbage) are skipped. Repeated file opens and connects collapse into one event. Dropped events
// in the window are reported as ErrDropped, alongside what was read.
func Read(r io.Reader, f Filter) ([]observe.Event, error) {
	var out []observe.Event
	var dropped error
	seen := map[string]bool{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		var l line
		if json.Unmarshal(sc.Bytes(), &l) != nil {
			continue
		}
		if l.RateLimitInfo != nil && !l.Time.Before(f.Since) {
			dropped = ErrDropped
		}
		for _, ev := range convert(&l, f) {
			if ev.Kind != observe.Exec {
				key := string(ev.Kind) + " " + ev.Target
				if seen[key] {
					continue
				}
				seen[key] = true
			}
			out = append(out, ev)
		}
	}
	return out, errors.Join(dropped, sc.Err())
}

func convert(l *line, f Filter) []observe.Event {
	switch {
	case l.ProcessExec != nil && f.match(&l.ProcessExec.Process, l.Time):
		p := l.ProcessExec.Process
		return []observe.Event{{Time: l.Time, Kind: observe.Exec, Target: p.Binary, Detail: clip(strings.TrimSpace(p.Binary+" "+p.Arguments), 256)}}
	case l.ProcessKprobe != nil && f.match(&l.ProcessKprobe.Process, l.Time):
		k := l.ProcessKprobe
		var out []observe.Event
		for _, a := range k.Args {
			switch {
			case a.FileArg != nil && a.FileArg.Path != "":
				out = append(out, observe.Event{Time: l.Time, Kind: observe.FileOpen, Target: a.FileArg.Path, Detail: k.Process.Binary + " via " + k.FunctionName})
			case a.PathArg != nil && a.PathArg.Path != "":
				out = append(out, observe.Event{Time: l.Time, Kind: observe.FileOpen, Target: a.PathArg.Path, Detail: k.Process.Binary + " via " + k.FunctionName})
			case a.SockArg != nil && a.SockArg.Daddr != "" && strings.Contains(k.FunctionName, "connect"):
				out = append(out, observe.Event{Time: l.Time, Kind: observe.Connect, Target: net.JoinHostPort(a.SockArg.Daddr, strconv.Itoa(int(a.SockArg.Dport))), Detail: k.Process.Binary + " via " + k.FunctionName})
			}
		}
		return out
	}
	return nil
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// Source reads Tetragon's export: from a file (ExportPath, node-local), or from the export-stdout container logs of
// the Tetragon DaemonSet pods in Namespace through the Kubernetes API (every node).
type Source struct {
	ExportPath string
	Namespace  string
	// Kinds limits what Observe returns; empty means every kind.
	Kinds []observe.Kind
	// HubblePath, if set, is a Cilium Hubble flow export (JSON lines) on this node; the DNS answers the twin
	// received are returned as observe.DNSAnswer events, so connect IPs map to the names the twin itself resolved.
	HubblePath string

	kube *kubeClient // nil: in-cluster, built on first use
}

// Observe returns the kernel events of the pods in namespace ns since a time. It fits engine.Engine.Observer.
func (s *Source) Observe(ctx context.Context, ns string, since time.Time) ([]observe.Event, error) {
	f := Filter{Namespace: ns, Since: since}
	var evs []observe.Event
	var err error
	if s.ExportPath != "" {
		evs, err = s.readFile(f)
	} else {
		evs, err = s.readPodLogs(ctx, f)
	}
	if s.HubblePath != "" {
		// best effort: answers only help name IPs; without them connects fall back to the runner's own lookups
		if fh, herr := os.Open(s.HubblePath); herr == nil {
			evs = append(evs, ReadHubbleDNS(fh, f)...)
			_ = fh.Close()
		}
	}
	if len(s.Kinds) > 0 {
		evs = slices.DeleteFunc(evs, func(e observe.Event) bool { return !slices.Contains(s.Kinds, e.Kind) })
	}
	return evs, err
}

// shortcut: reads the whole current export file per call and misses events rotated out mid-run (Tetragon rotates
// at export-file-max-size-mb, 10 MB by default); tail with offsets if runs outlast a rotation.
func (s *Source) readFile(f Filter) ([]observe.Event, error) {
	fh, err := os.Open(s.ExportPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = fh.Close() }()
	return Read(fh, f)
}

const (
	saDir           = "/var/run/secrets/kubernetes.io/serviceaccount"
	tetragonPods    = "app.kubernetes.io/name=tetragon"
	exportContainer = "export-stdout"
)

type kubeClient struct {
	base, token string
	http        *http.Client
}

func inCluster() (*kubeClient, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" {
		return nil, errors.New("tetragon: not running in a cluster; set tetragon.export_path instead")
	}
	tok, err := os.ReadFile(saDir + "/token")
	if err != nil {
		return nil, fmt.Errorf("tetragon: read service account token: %w", err)
	}
	pool := x509.NewCertPool()
	if ca, err := os.ReadFile(saDir + "/ca.crt"); err != nil || !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("tetragon: no service account CA")
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	return &kubeClient{base: "https://" + net.JoinHostPort(host, port), token: strings.TrimSpace(string(tok)), http: &http.Client{Transport: tr, Timeout: 30 * time.Second}}, nil
}

func (c *kubeClient) get(ctx context.Context, path string, q url.Values) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path+"?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		_ = resp.Body.Close()
		return nil, fmt.Errorf("tetragon: GET %s: %d %s", path, resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return resp.Body, nil
}

func (s *Source) readPodLogs(ctx context.Context, f Filter) ([]observe.Event, error) {
	if s.kube == nil {
		c, err := inCluster()
		if err != nil {
			return nil, err
		}
		s.kube = c
	}
	body, err := s.kube.get(ctx, "/api/v1/namespaces/"+url.PathEscape(s.Namespace)+"/pods", url.Values{"labelSelector": {tetragonPods}})
	if err != nil {
		return nil, err
	}
	var pods struct {
		Items []struct {
			Metadata struct{ Name string } `json:"metadata"`
		} `json:"items"`
	}
	err = json.NewDecoder(body).Decode(&pods)
	_ = body.Close()
	if err != nil {
		return nil, err
	}
	if len(pods.Items) == 0 {
		return nil, fmt.Errorf("tetragon: no pods labelled %s in namespace %s", tetragonPods, s.Namespace)
	}
	var out []observe.Event
	var errs []error
	q := url.Values{"container": {exportContainer}, "sinceTime": {f.Since.UTC().Format(time.RFC3339)}}
	for _, p := range pods.Items { // one pod per node: a node we cannot read is a gap in the evidence
		rc, err := s.kube.get(ctx, "/api/v1/namespaces/"+url.PathEscape(s.Namespace)+"/pods/"+url.PathEscape(p.Metadata.Name)+"/log", q)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		evs, err := Read(rc, f)
		_ = rc.Close()
		out = append(out, evs...)
		errs = append(errs, err)
	}
	return out, errors.Join(errs...)
}

// hubbleLine is one exported Hubble flow (cilium api/v1/flow/flow.proto: Flow.time, source, destination, l7.dns).
type hubbleLine struct {
	Flow *struct {
		Time        time.Time                  `json:"time"`
		Source      struct{ Namespace string } `json:"source"`
		Destination struct{ Namespace string } `json:"destination"`
		L7          *struct {
			DNS *struct {
				Query string   `json:"query"`
				IPs   []string `json:"ips"`
			} `json:"dns"`
		} `json:"l7"`
	} `json:"flow"`
}

// ReadHubbleDNS returns the DNS answers (Hubble L7 DNS visibility, which needs a Cilium DNS policy on the twin) to
// or from f.Namespace since f.Since, one observe.DNSAnswer per answer IP. Other lines are skipped.
func ReadHubbleDNS(r io.Reader, f Filter) []observe.Event {
	var out []observe.Event
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		var l hubbleLine
		if json.Unmarshal(sc.Bytes(), &l) != nil || l.Flow == nil || l.Flow.L7 == nil || l.Flow.L7.DNS == nil || l.Flow.Time.Before(f.Since) ||
			(l.Flow.Source.Namespace != f.Namespace && l.Flow.Destination.Namespace != f.Namespace) {
			continue
		}
		name := strings.TrimSuffix(l.Flow.L7.DNS.Query, ".")
		for _, ip := range l.Flow.L7.DNS.IPs {
			out = append(out, observe.Event{Time: l.Flow.Time, Kind: observe.DNSAnswer, Target: name, Detail: ip})
		}
	}
	return out
}
