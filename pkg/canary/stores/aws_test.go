package stores

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// fakeAWS serves a JSON 1.1 API, checking SigV4 and dispatching on X-Amz-Target.
func fakeAWS(t *testing.T, service string, handle func(target string, in map[string]any) (int, any)) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if r.Method != http.MethodPost || r.URL.Path != "/" ||
			!strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AKIAFAKEEXAMPLE0001/") || !strings.Contains(auth, "/eu-west-1/"+service+"/aws4_request") ||
			r.Header.Get("Content-Type") != "application/x-amz-json-1.1" || r.Header.Get("X-Amz-Security-Token") != "fake-session" {
			t.Errorf("bad request: %s %s auth=%q", r.Method, r.URL.Path, auth)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var in map[string]any
		decodeBody(t, r, &in)
		code, out := handle(r.Header.Get("X-Amz-Target"), in)
		w.WriteHeader(code)
		writeJSON(w, out)
	}))
}

func awsEnv(url string) Env {
	return envMap(map[string]string{"AWS_REGION": "eu-west-1", "AWS_ENDPOINT_URL": url,
		"AWS_ACCESS_KEY_ID": "AKIAFAKEEXAMPLE0001", "AWS_SECRET_ACCESS_KEY": "fake/secret/key", "AWS_SESSION_TOKEN": "fake-session"})
}

func TestSecretsManager(t *testing.T) {
	held := map[string]string{}
	notFound := map[string]string{"__type": "com.amazonaws.secretsmanager#ResourceNotFoundException", "message": "no such secret"}
	srv := fakeAWS(t, "secretsmanager", func(target string, in map[string]any) (int, any) {
		id, _ := in["SecretId"].(string)
		switch target {
		case "secretsmanager.PutSecretValue":
			if in["ClientRequestToken"] == "" {
				t.Error("missing ClientRequestToken")
			}
			if _, ok := held[id]; !ok {
				return 400, notFound
			}
			held[id] = in["SecretString"].(string)
			return 200, map[string]string{"VersionId": "v-2"}
		case "secretsmanager.CreateSecret":
			held[in["Name"].(string)] = in["SecretString"].(string)
			return 200, map[string]string{"VersionId": "v-1"}
		case "secretsmanager.GetSecretValue":
			if v, ok := held[id]; ok {
				return 200, map[string]string{"SecretString": v}
			}
		case "secretsmanager.DeleteSecret":
			if in["ForceDeleteWithoutRecovery"] != true {
				t.Error("delete must skip the recovery window")
			}
			if _, ok := held[id]; ok {
				delete(held, id)
				return 200, map[string]string{}
			}
		default:
			t.Errorf("unexpected target %s", target)
		}
		return 400, notFound
	})
	defer srv.Close()
	if res := lifecycle(t, awsEnv(srv.URL), "aws_secretsmanager", "prod/payments/api-key", canarySecret); res.Version != "v-1" {
		t.Fatalf("version = %q", res.Version)
	}
	for _, p := range []string{"prod/../x", "a b", "arn:aws:s3:::bucket", "/lead"} {
		if CheckPath("aws_secretsmanager", p) == nil {
			t.Errorf("CheckPath(%q) should fail", p)
		}
	}
	if err := CheckPath("aws_secretsmanager", "arn:aws:secretsmanager:eu-west-1:123456789012:secret:prod/api-AbCdEf"); err != nil {
		t.Error(err)
	}
}

func TestSSM(t *testing.T) {
	held := map[string]string{}
	notFound := map[string]string{"__type": "ParameterNotFound"}
	srv := fakeAWS(t, "ssm", func(target string, in map[string]any) (int, any) {
		name, _ := in["Name"].(string)
		switch target {
		case "AmazonSSM.PutParameter":
			if in["Type"] != "SecureString" || in["Overwrite"] != true {
				t.Errorf("bad PutParameter %v", in["Type"])
			}
			held[name] = in["Value"].(string)
			return 200, map[string]int{"Version": 4}
		case "AmazonSSM.GetParameter":
			if in["WithDecryption"] != true {
				t.Error("GetParameter must decrypt")
			}
			if v, ok := held[name]; ok {
				return 200, map[string]any{"Parameter": map[string]string{"Value": v}}
			}
		case "AmazonSSM.DeleteParameter":
			if _, ok := held[name]; ok {
				delete(held, name)
				return 200, map[string]string{}
			}
		}
		return 400, notFound
	})
	defer srv.Close()
	if res := lifecycle(t, awsEnv(srv.URL), "aws_ssm", "/prod/payments/api-key", canarySecret); res.Version != "4" {
		t.Fatalf("version = %q", res.Version)
	}
	for _, p := range []string{"prod/x", "/prod/../x", "/a//b", "/a b"} {
		if CheckPath("aws_ssm", p) == nil {
			t.Errorf("CheckPath(%q) should fail", p)
		}
	}
	if CheckPath("aws_ssm", "plain-name") != nil {
		t.Error("plain names are valid")
	}
}

func TestAWSConfig(t *testing.T) {
	for _, env := range []map[string]string{
		{"AWS_ACCESS_KEY_ID": "AKIAFAKE", "AWS_SECRET_ACCESS_KEY": "x"},
		{"AWS_REGION": "eu-west-1", "AWS_ACCESS_KEY_ID": "AKIAFAKE"},
		{"AWS_REGION": "eu-west-1", "AWS_ACCESS_KEY_ID": "AKIAFAKE", "AWS_SECRET_ACCESS_KEY": "x", "AWS_ENDPOINT_URL": "http://sm.example.com"},
	} {
		if _, err := Do(t.Context(), envMap(env), "verify", "aws_ssm", "/x", canarySecret); err == nil {
			t.Errorf("env %v should fail", env)
		}
	}
}
