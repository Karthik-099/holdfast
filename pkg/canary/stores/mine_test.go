package stores

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// fake Kubernetes API: secrets by namespace/name.
func TestKubernetesStore(t *testing.T) {
	var mu sync.Mutex
	secrets := map[string]map[string]any{"payments/real-db": {"metadata": map[string]any{"name": "real-db", "resourceVersion": "1"}, "data": map[string]string{}}}
	rv := 10
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer sa-token" {
			t.Errorf("auth %q", r.Header.Get("Authorization"))
		}
		rest, ok := strings.CutPrefix(r.URL.Path, "/api/v1/namespaces/")
		ns, tail, _ := strings.Cut(rest, "/secrets")
		if !ok {
			http.NotFound(w, r)
			return
		}
		name := strings.TrimPrefix(tail, "/")
		switch r.Method {
		case http.MethodGet, http.MethodDelete:
			s, ok := secrets[ns+"/"+name]
			if !ok {
				http.NotFound(w, r)
				return
			}
			if r.Method == http.MethodDelete {
				delete(secrets, ns+"/"+name)
			}
			writeJSON(w, s)
		case http.MethodPost, http.MethodPut:
			var in k8sSecret
			decodeBody(t, r, &in)
			if len(in.Metadata.Labels) != 0 || in.Kind != "Secret" {
				t.Errorf("secret shape %+v", in)
			}
			if r.Method == http.MethodPost && name != "" || r.Method == http.MethodPut && in.Metadata.ResourceVersion == "" {
				t.Errorf("%s %s rv=%q", r.Method, r.URL.Path, in.Metadata.ResourceVersion)
			}
			rv++
			data := map[string][]byte{}
			for k, v := range in.StringData {
				data[k] = []byte(v)
			}
			obj := map[string]any{"metadata": map[string]any{"name": in.Metadata.Name, "labels": in.Metadata.Labels, "resourceVersion": strconv.Itoa(rv)}, "data": data}
			secrets[ns+"/"+in.Metadata.Name] = obj
			writeJSON(w, obj)
		}
	}))
	defer ts.Close()
	env := envMap(map[string]string{"HOLDFAST_K8S_API": ts.URL, "HOLDFAST_K8S_TOKEN": "sa-token"})
	res := lifecycle(t, env, "kubernetes", "payments/billing-env", canarySecret)
	if res.Version == "" {
		t.Error("no resourceVersion")
	}
	// a Secret Holdfast did not create is never overwritten
	if _, err := Do(context.Background(), env, "plant", "kubernetes", "payments/real-db", canarySecret); err == nil || !strings.Contains(err.Error(), "refusing to overwrite") {
		t.Fatalf("overwrite real secret: %v", err)
	}
	// a retried plant (the first result was lost) finds its own canary and succeeds
	if _, err := Do(context.Background(), env, "plant", "kubernetes", "payments/again", canarySecret); err != nil {
		t.Fatal(err)
	}
	if _, err := Do(context.Background(), env, "plant", "kubernetes", "payments/again", canarySecret); err != nil {
		t.Fatalf("retried plant: %v", err)
	}
	for _, bad := range []string{"payments", "Payments/x", "a.b/x", "ns/../x"} {
		if CheckPath("kubernetes", bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestDocumentStore(t *testing.T) {
	dir := t.TempDir()
	env := envMap(map[string]string{"HOLDFAST_CANARY_DOC_DIR": dir})
	s := canarySecret
	s.Beacon = "https://holdfast.example.com/api/v1/beacons/hfb_test"
	for _, p := range []string{"finance/break-glass.md", "it/access.html", "it/access.docx", "it/access.pdf"} {
		lifecycle(t, env, "document", p, s)
	}
	if _, err := Do(context.Background(), env, "plant", "document", "it/access.docx", s); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "it/access.docx"))
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatalf("docx is not a zip: %v", err)
	}
	var all strings.Builder
	for _, f := range zr.File {
		rc, _ := f.Open()
		x, _ := io.ReadAll(rc)
		all.Write(x)
	}
	if !strings.Contains(all.String(), s.Beacon) || !strings.Contains(all.String(), s.Value) {
		t.Fatal("docx lacks beacon or value")
	}
	pdf, _ := RenderDocument("pdf", s)
	if !bytes.HasPrefix(pdf, []byte("%PDF-1.4")) || !bytes.Contains(pdf, []byte("/URI ("+s.Beacon+")")) || !bytes.HasSuffix(pdf, []byte("%%EOF\n")) {
		t.Fatal("pdf shape")
	}
	for _, bad := range []string{"../x.md", "/etc/x.md", "x.exe", "a/../../x.md", `c:\x.md`} {
		if CheckPath("document", bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestInsertSQL(t *testing.T) {
	got, err := InsertSQL("postgres", "public.customers.email", "o'brien@acme.test")
	if err != nil || got != `INSERT INTO "public"."customers" ("email") VALUES ('o''brien@acme.test');`+"\n" {
		t.Fatalf("postgres: %q %v", got, err)
	}
	got, err = InsertSQL("mysql", "crm.leads.token", `a\'b`)
	if err != nil || got != "INSERT INTO `crm`.`leads` (`token`) VALUES ('a\\\\''b');\n" {
		t.Fatalf("mysql: %q %v", got, err)
	}
	for _, bad := range []string{"customers.email", `public.cust"omers.email`, "a.b.c.d", "public.x;drop.y"} {
		if _, err := InsertSQL("postgres", bad, "v"); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if (pgStore{dsn: "postgres://x"}).RevokeValue(context.Background(), "a.b.c", "") == nil {
		t.Fatal("revoke without a value must refuse")
	}
}

// fake IAM (query protocol, XML) and EventBridge (JSON 1.1) on one endpoint.
func TestAWSIAMStore(t *testing.T) {
	var mu sync.Mutex
	users := map[string]bool{}
	policies := map[string]bool{}
	keys := map[string][]string{}
	events := map[string]map[string]any{}
	n := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKIAFAKEEXAMPLE0001/") {
			t.Errorf("unsigned request")
		}
		if target := r.Header.Get("X-Amz-Target"); target != "" {
			var in map[string]any
			decodeBody(t, r, &in)
			op := strings.TrimPrefix(target, "AWSEvents.")
			name, _ := in["Name"].(string)
			if name == "" {
				name, _ = in["Rule"].(string)
			}
			switch op {
			case "DescribeConnection", "UpdateApiDestination":
				if op == "DescribeConnection" && events["conn"+name] == nil || op == "UpdateApiDestination" && events["dest"+name] == nil {
					w.WriteHeader(400)
					writeJSON(w, map[string]string{"__type": "ResourceNotFoundException"})
					return
				}
				writeJSON(w, map[string]string{"ConnectionArn": "arn:conn", "ApiDestinationArn": "arn:dest"})
			case "CreateConnection":
				events["conn"+name] = in
				writeJSON(w, map[string]string{"ConnectionArn": "arn:conn"})
			case "CreateApiDestination":
				if !strings.HasPrefix(in["InvocationEndpoint"].(string), "https://holdfast.example.com/api/v1/beacons/") {
					t.Errorf("destination %v", in)
				}
				events["dest"+name] = in
				writeJSON(w, map[string]string{"ApiDestinationArn": "arn:dest"})
			case "PutRule":
				events["rule"] = in
				writeJSON(w, map[string]string{})
			case "PutTargets", "RemoveTargets", "DeleteRule", "DeleteApiDestination", "DeleteConnection":
				writeJSON(w, map[string]string{})
			default:
				t.Errorf("events op %s", op)
			}
			return
		}
		_ = r.ParseForm()
		f := r.PostForm
		user := f.Get("UserName")
		x := func(s string) { w.Header().Set("Content-Type", "text/xml"); _, _ = w.Write([]byte(s)) }
		noSuch := func() {
			w.WriteHeader(404)
			x(`<ErrorResponse><Error><Type>Sender</Type><Code>NoSuchEntity</Code><Message>nope</Message></Error></ErrorResponse>`)
		}
		action := f.Get("Action")
		switch action {
		case "CreateUser":
			if users[user] {
				w.WriteHeader(409)
				x(`<ErrorResponse><Error><Code>EntityAlreadyExists</Code></Error></ErrorResponse>`)
				return
			}
			users[user] = true
			x(`<CreateUserResponse><CreateUserResult><User><UserName>` + user + `</UserName></User></CreateUserResult></CreateUserResponse>`)
		case "GetUser":
			if !users[user] {
				noSuch()
				return
			}
			x(`<GetUserResponse><GetUserResult><User><UserName>` + user + `</UserName></User></GetUserResult></GetUserResponse>`)
		case "PutUserPolicy":
			if !strings.Contains(f.Get("PolicyDocument"), `"Effect":"Deny","Action":"*"`) {
				t.Errorf("policy %s", f.Get("PolicyDocument"))
			}
			policies[user] = true
			x(`<PutUserPolicyResponse/>`)
		case "GetUserPolicy":
			if !policies[user] {
				noSuch()
				return
			}
			x(`<GetUserPolicyResponse><GetUserPolicyResult><UserName>` + user + `</UserName><PolicyName>deny-all</PolicyName><PolicyDocument>x</PolicyDocument></GetUserPolicyResult></GetUserPolicyResponse>`)
		case "ListAccessKeys":
			if !users[user] {
				noSuch()
				return
			}
			var b strings.Builder
			for _, k := range keys[user] {
				b.WriteString(`<member><AccessKeyId>` + k + `</AccessKeyId><Status>Active</Status><UserName>` + user + `</UserName></member>`)
			}
			x(`<ListAccessKeysResponse><ListAccessKeysResult><AccessKeyMetadata>` + b.String() + `</AccessKeyMetadata></ListAccessKeysResult></ListAccessKeysResponse>`)
		case "CreateAccessKey":
			n++
			id := "AKIAFAKEFAKEFAKE000" + string(rune('0'+n))
			keys[user] = append(keys[user], id)
			x(`<CreateAccessKeyResponse><CreateAccessKeyResult><AccessKey><UserName>` + user + `</UserName><AccessKeyId>` + id + `</AccessKeyId><Status>Active</Status><SecretAccessKey>fake-secret-` + id + `</SecretAccessKey></AccessKey></CreateAccessKeyResult></CreateAccessKeyResponse>`)
		case "DeleteAccessKey":
			var kept []string
			for _, k := range keys[user] {
				if k != f.Get("AccessKeyId") {
					kept = append(kept, k)
				}
			}
			keys[user] = kept
			x(`<DeleteAccessKeyResponse/>`)
		case "CreateRole":
			x(`<CreateRoleResponse><CreateRoleResult><Role><Arn>arn:aws:iam::000000000000:role/` + f.Get("RoleName") + `</Arn></Role></CreateRoleResult></CreateRoleResponse>`)
		case "PutRolePolicy", "DeleteRolePolicy", "DeleteRole":
			x(`<` + action + `Response/>`)
		case "DeleteUserPolicy":
			delete(policies, user)
			x(`<DeleteUserPolicyResponse/>`)
		case "DeleteUser":
			delete(users, user)
			x(`<DeleteUserResponse/>`)
		default:
			t.Errorf("iam action %s", action)
		}
	}))
	defer ts.Close()
	env := envMap(map[string]string{"AWS_REGION": "us-east-1", "AWS_ACCESS_KEY_ID": "AKIAFAKEEXAMPLE0001", "AWS_SECRET_ACCESS_KEY": "fake", "AWS_ENDPOINT_URL": ts.URL})
	ctx := context.Background()
	s := Secret{Name: "breakglass", Kind: "aws_access_key", Beacon: "https://holdfast.example.com/api/v1/beacons/hfb_x"}
	res, err := Do(ctx, env, "plant", "aws_iam", "svc-backup-reader", s)
	if err != nil {
		t.Fatal(err)
	}
	if res.Value != "AKIAFAKEFAKEFAKE0001" || res.Fields["aws_secret_access_key"] != "fake-secret-AKIAFAKEFAKEFAKE0001" {
		t.Fatalf("plant: %+v", res)
	}
	pattern := events["rule"]["EventPattern"].(string)
	if !strings.Contains(pattern, `"accessKeyId":["AKIAFAKEFAKEFAKE0001"]`) || events["rule"]["State"] != "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS" {
		t.Fatalf("rule: %v", events["rule"])
	}
	if _, err := Do(ctx, env, "verify", "aws_iam", "svc-backup-reader", Secret{Value: res.Value}); err != nil {
		t.Fatalf("verify: %v", err)
	}
	rot, err := Do(ctx, env, "rotate", "aws_iam", "svc-backup-reader", s)
	if err != nil || rot.Value == res.Value {
		t.Fatalf("rotate: %+v %v", rot, err)
	}
	if len(keys["svc-backup-reader"]) != 1 {
		t.Fatalf("old key kept: %v", keys)
	}
	// the rule still watches the old key for the grace window
	if p := events["rule"]["EventPattern"].(string); !strings.Contains(p, res.Value) || !strings.Contains(p, rot.Value) {
		t.Fatalf("rotated rule: %s", p)
	}
	if _, err := Do(ctx, env, "verify", "aws_iam", "svc-backup-reader", Secret{Value: res.Value}); !errors.Is(err, ErrMismatch) {
		t.Fatalf("verify old key: %v", err)
	}
	// a user Holdfast did not create is refused
	users["alice-admin"] = true
	if _, err := Do(ctx, env, "plant", "aws_iam", "alice-admin", s); err == nil || !strings.Contains(err.Error(), "not a Holdfast canary") {
		t.Fatalf("foreign user: %v", err)
	}
	if _, err := Do(ctx, env, "revoke", "aws_iam", "alice-admin", s); err == nil {
		t.Fatal("revoked a foreign user")
	}
	if _, err := Do(ctx, env, "revoke", "aws_iam", "svc-backup-reader", s); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if users["svc-backup-reader"] {
		t.Fatal("user kept")
	}
	if _, err := Do(ctx, env, "revoke", "aws_iam", "svc-backup-reader", s); err != nil {
		t.Fatalf("revoke twice: %v", err)
	}
}
