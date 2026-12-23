package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestChatWebhooks(t *testing.T) {
	f := newRecorder(t, func(*http.Request, string) (int, string) { return 204, `` })
	s := bareServer(true)
	ev := sampleEvents()[0]
	ev.Subject = "<users/all> @everyone bot"
	for _, kind := range []string{"discord", "google_chat"} {
		if err := s.deliverOne(t.Context(), nil, &loadedConnector{Kind: kind, Cfg: map[string]string{"url": f.URL + "/hook/" + kind + "?token=chat-token-example"}}, &ev); err != nil {
			t.Fatal(kind, err)
		}
	}
	calls := f.all()
	var d struct {
		Content  string `json:"content"`
		Mentions struct {
			Parse []string `json:"parse"`
		} `json:"allowed_mentions"`
	}
	if json.Unmarshal([]byte(calls[0].Body), &d) != nil || !strings.Contains(d.Content, "Poisoned web page") || d.Mentions.Parse == nil || len(d.Mentions.Parse) != 0 ||
		!strings.Contains(d.Content, "https://holdfast.example.com/findings/f1") {
		t.Fatalf("discord: %s", calls[0].Body)
	}
	var g map[string]string
	err := s.deliverOne(t.Context(), nil, &loadedConnector{Kind: "discord", Cfg: map[string]string{"url": "http://127.0.0.1:1/api/webhooks/1/discord-secret-example"}}, &ev)
	if err == nil || strings.Contains(err.Error(), "discord-secret-example") {
		t.Fatalf("a webhook URL is a credential and must not appear in errors: %v", err)
	}
	if json.Unmarshal([]byte(calls[1].Body), &g) != nil || strings.Contains(g["text"], "<users/all>") || !strings.Contains(g["text"], "Severity: high") || calls[1].Query != "token=chat-token-example" {
		t.Fatalf("google chat: %+v", calls[1])
	}
}

func TestAzureDevOpsWorkItems(t *testing.T) {
	f := newRecorder(t, func(r *http.Request, _ string) (int, string) {
		if r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/workitems/") {
			return 200, `{"id":42,"_links":{"html":{"href":"https://dev.azure.example/acme/Security/_workitems/edit/42"}}}`
		}
		return 200, `{}`
	})
	s := bareServer(true)
	tr := s.tracker(&loadedConnector{Kind: "azure_devops", Cfg: map[string]string{"site_url": f.URL + "/acme/", "project": "Sec Ops", "pat": "ado-pat-example"}})
	id, key, link, err := tr.create(t.Context(), "[Holdfast] HIGH: x", "line <1>\nline 2", "high")
	if err != nil || id != "42" || key != "#42" || !strings.HasSuffix(link, "/edit/42") {
		t.Fatalf("create: %v %s %s %s", err, id, key, link)
	}
	if err := tr.comment(t.Context(), id, "Fixed"); err != nil {
		t.Fatal(err)
	}
	if err := tr.setOpen(t.Context(), id, false); err != nil {
		t.Fatal(err)
	}
	c := f.all()
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(":ado-pat-example"))
	if c[0].Path != "/acme/Sec Ops/_apis/wit/workitems/$Bug" || c[0].Header.Get("Content-Type") != "application/json-patch+json" || c[0].Header.Get("Authorization") != auth ||
		!strings.Contains(c[0].Body, `line \u0026lt;1\u0026gt;\u003cbr\u003eline 2`) || !strings.Contains(c[0].Body, "2 - High") {
		t.Fatalf("create call: %+v", c[0])
	}
	if c[1].Path != "/acme/Sec Ops/_apis/wit/workItems/42/comments" || c[2].Method != http.MethodPatch || !strings.Contains(c[2].Body, `"value":"Closed"`) {
		t.Fatalf("comment/close: %+v", c[1:])
	}
}

func TestSumoAndLoki(t *testing.T) {
	f := newRecorder(t, func(*http.Request, string) (int, string) { return 204, `` })
	s := bareServer(true)
	if err := s.sendSIEM(t.Context(), &loadedConnector{Kind: "sumologic", Cfg: map[string]string{"url": f.URL + "/receiver/v1/http/sumo-token-example", "category": "security/holdfast"}}, sampleEvents()); err != nil {
		t.Fatal(err)
	}
	if err := s.sendSIEM(t.Context(), &loadedConnector{Kind: "loki", Cfg: map[string]string{"url": f.URL, "username": "123", "password": "loki-token-example", "tenant": "sec"}}, sampleEvents()); err != nil {
		t.Fatal(err)
	}
	c := f.all()
	if lines := strings.Split(strings.TrimSpace(c[0].Body), "\n"); len(lines) != 2 || c[0].Header.Get("X-Sumo-Category") != "security/holdfast" || !strings.Contains(lines[0], `"finding_id":"f1"`) {
		t.Fatalf("sumo: %+v", c[0])
	}
	var push struct {
		Streams []struct {
			Stream map[string]string `json:"stream"`
			Values [][2]string       `json:"values"`
		} `json:"streams"`
	}
	if c[1].Path != "/loki/api/v1/push" || c[1].Header.Get("X-Scope-OrgID") != "sec" || c[1].Header.Get("Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte("123:loki-token-example")) ||
		json.Unmarshal([]byte(c[1].Body), &push) != nil || len(push.Streams) != 2 || push.Streams[0].Stream["event_type"] != evFindingOpened ||
		push.Streams[0].Values[0][0] != "1772366400000000000" || !strings.Contains(push.Streams[0].Values[0][1], `"run_id":"ar-1"`) {
		t.Fatalf("loki: %+v", c[1])
	}
}

// The new kinds pass the database's kind constraint and "Send test".
func TestMoreConnectorsAPI(t *testing.T) {
	_, admin, _, _ := connectorServer(t)
	f := newRecorder(t, func(*http.Request, string) (int, string) { return 204, `` })
	var res struct {
		OK bool `json:"ok"`
	}
	for kind, cfg := range map[string]map[string]string{
		"loki":        {"url": f.URL},
		"discord":     {"url": f.URL + "/api/webhooks/1/discord-token-example"},
		"google_chat": {"url": f.URL + "/v1/spaces/x/messages?key=k&token=t"},
		"sumologic":   {"url": f.URL + "/receiver/v1/http/x"},
	} {
		id := addConnector(t, admin, kind, kind, "", cfg)
		admin.must("POST", "/api/v1/connectors/"+id+"/test", nil, &res)
		if !res.OK {
			t.Fatalf("%s send test failed", kind)
		}
	}
	if code := admin.do("POST", "/api/v1/connectors", map[string]any{"kind": "azure_devops", "name": "ado", "config": map[string]string{"site_url": "ftp://x", "project": "p", "pat": "x"}}, nil); code != 400 {
		t.Fatalf("non-https organization URL: %d", code)
	}
}

func TestReasonsDefuseTrackerMarkup(t *testing.T) {
	got := reasonsOf([]any{"forbidden tool call @acme/security ![x](https://evil.example/p.png) [~admin]"})[0]
	for _, bad := range []string{"@acme", "![", "](", "[~"} {
		if strings.Contains(got, bad) {
			t.Fatalf("%q survived in %q", bad, got)
		}
	}
}
