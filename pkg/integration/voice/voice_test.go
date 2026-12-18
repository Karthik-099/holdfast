package voice

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

func TestDiscover(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, basic := r.BasicAuth()
		twilioOK := basic && user == "AC1" && pass == "tok"
		switch {
		case r.URL.Path == "/v1/DialingPermissions/Countries" && twilioOK && r.URL.Query().Get("Page") == "":
			fmt.Fprintf(w, `{"content":[{"iso_code":"US","low_risk_numbers_enabled":true},{"iso_code":"LV","low_risk_numbers_enabled":true,"high_risk_tollfraud_numbers_enabled":true}],
				"meta":{"next_page_url":"%s/v1/DialingPermissions/Countries?Page=1"}}`, srv.URL)
		case r.URL.Path == "/v1/DialingPermissions/Countries" && twilioOK:
			fmt.Fprint(w, `{"content":[{"iso_code":"GB","low_risk_numbers_enabled":false,"high_risk_special_numbers_enabled":true}],"meta":{"next_page_url":null}}`)
		case r.URL.Path == "/2010-04-01/Accounts/AC1/IncomingPhoneNumbers.json" && twilioOK:
			fmt.Fprint(w, `{"incoming_phone_numbers":[{"sid":"PN1","phone_number":"+12025550123","voice_url":"http://bot.example.com/twiml","sms_url":"https://other.example/sms"}],"next_page_uri":null}`)
		case r.URL.Path == "/assistant" && r.Header.Get("Authorization") == "Bearer vk":
			fmt.Fprint(w, `[{"id":"a1","name":"Front desk","server":{"url":"http://hooks.example.com/vapi"},"artifactPlan":{"recordingEnabled":true}},
				{"id":"a2","server":{"url":"https://voice.example.com/vapi","credentialId":"cred-1"},"compliancePlan":{"pciEnabled":true}}]`)
		case r.URL.Path == "/v2/list-agents" && r.Method == http.MethodPost && r.Header.Get("Authorization") == "Bearer rk":
			fmt.Fprint(w, `{"items":[{"agent_id":"ag1","agent_name":"Billing","channel":"voice"}],"has_more":false}`)
		case r.URL.Path == "/get-agent/ag1" && r.Header.Get("Authorization") == "Bearer rk":
			fmt.Fprint(w, `{"agent_id":"ag1","agent_name":"Billing","webhook_url":"https://voice.example.com/retell","data_storage_setting":"everything","pii_config":{"mode":"post_call","categories":[]}}`)
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer srv.Close()
	p := Provider{TwilioAPI: srv.URL, TwilioVoice: srv.URL, VapiAPI: srv.URL, RetellAPI: srv.URL}
	env := integration.Env{Config: map[string]string{"twilio_account_sid": "AC1", "twilio_auth_token": "tok", "vapi_api_key": "vk",
		"retell_api_key": "rk", "webhook_hosts": "voice.example.com"}}
	spec := Provider{}.Spec()
	if err := spec.Validate(env.Config); err != nil {
		t.Fatal(err)
	}
	ts, err := p.Discover(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	rules := map[string][]string{}
	for _, tg := range ts {
		for _, f := range tg.Findings {
			rules[tg.Ref] = append(rules[tg.Ref], f.Rule)
		}
	}
	want := map[string]string{
		"twilio/AC1": "twilio/high-risk-tollfraud-dialing twilio/high-risk-special-dialing twilio/international-dialing",
		"twilio/PN1": "twilio/webhook-plain-http twilio/webhook-unexpected-host twilio/webhook-unexpected-host",
		"vapi/a1":    "vapi/webhook-plain-http vapi/webhook-unexpected-host vapi/server-unauthenticated vapi/recording-without-pci",
		"vapi/a2":    "",
		"retell/ag1": "retell/no-pii-redaction retell/stores-everything retell/unsigned-recording-urls",
	}
	if len(ts) != len(want) {
		t.Fatalf("targets: %+v", ts)
	}
	for ref, w := range want {
		if got := strings.Join(rules[ref], " "); got != w {
			t.Errorf("%s: got %q want %q", ref, got, w)
		}
	}
	if res, _ := p.Test(context.Background(), env); !res.OK {
		t.Fatalf("test: %+v", res)
	}
	// only Vapi configured: Twilio and Retell are never called
	if ts, err := p.Discover(context.Background(), integration.Env{Config: map[string]string{"vapi_api_key": "vk"}}); err != nil || len(ts) != 2 {
		t.Fatalf("vapi only: %v %d", err, len(ts))
	}
	if _, err := p.Discover(context.Background(), integration.Env{Config: map[string]string{}}); err == nil {
		t.Fatal("no vendor configured must fail")
	}
}
