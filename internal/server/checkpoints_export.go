package server

import (
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // G501: S3 requires Content-MD5 on Object Lock uploads; integrity only, not security
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"golang.org/x/oauth2/google"
)

// Test hooks: API bases (scheme -> base URL) and token sources. Production leaves them empty.
var (
	checkpointBase       = map[string]string{}
	checkpointGCPToken   func(context.Context) (string, error)
	checkpointAzureToken func(context.Context) (string, error)
)

// exportKind names the export target's kind for the UI without its location.
func exportKind(dest string) string {
	switch {
	case dest == "":
		return ""
	case strings.HasPrefix(dest, "s3://"):
		return "s3-object-lock"
	case strings.HasPrefix(dest, "gs://"):
		return "gcs"
	case strings.HasPrefix(dest, "https://"):
		return "azure-immutable-blob"
	case strings.HasPrefix(dest, "file://"):
		return "directory"
	}
	return "unknown"
}

// exportCheckpoint writes one signed checkpoint (name is org/seq-id.json) to the configured write-once store and
// returns where it went.
func (s *Server) exportCheckpoint(ctx context.Context, name string, body []byte) (string, error) {
	c := s.Cfg.Evidence.Checkpoints
	dest := strings.TrimRight(c.Export, "/")
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	hc := s.conn // SSRF-guarded, egress proxy aware
	if len(checkpointBase) > 0 {
		hc = http.DefaultClient
	}
	until := time.Now().Add(c.Retain()).UTC()
	switch {
	case strings.HasPrefix(dest, "file://"):
		dir := strings.TrimPrefix(dest, "file://")
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			return "", err
		}
		// O_EXCL and read-only: a checkpoint is never overwritten through Holdfast
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o400)
		if err != nil {
			return "", err
		}
		if _, err := f.Write(body); err != nil {
			_ = f.Close()
			return "", err
		}
		return "file://" + p, f.Close()
	case strings.HasPrefix(dest, "s3://"):
		return putS3(ctx, hc, dest, name, c.Region, body, until)
	case strings.HasPrefix(dest, "gs://"):
		return putGCS(ctx, hc, dest, name, body)
	case strings.HasPrefix(dest, "https://"):
		return putAzure(ctx, hc, dest, name, body, until)
	}
	return "", fmt.Errorf("unsupported checkpoint export %q", exportKind(dest))
}

func splitBucket(dest, scheme string) (bucket, prefix string) {
	bucket, prefix, _ = strings.Cut(strings.TrimPrefix(dest, scheme), "/")
	if prefix != "" {
		prefix += "/"
	}
	return bucket, prefix
}

// putS3 uploads with Object Lock in COMPLIANCE mode: not even the bucket's root account can delete or shorten it
// before retain-until. The bucket must have Object Lock enabled; Content-MD5 is mandatory for such uploads.
func putS3(ctx context.Context, hc *http.Client, dest, name, region string, body []byte, until time.Time) (string, error) {
	bucket, prefix := splitBucket(dest, "s3://")
	ac, err := awsconfig.LoadDefaultConfig(ctx, func(o *awsconfig.LoadOptions) error {
		if region != "" {
			o.Region = region
		}
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("aws credentials: %w", err)
	}
	if ac.Region == "" {
		return "", errors.New("evidence.checkpoints.region (or AWS_REGION) is required for s3")
	}
	base := "https://" + bucket + ".s3." + ac.Region + ".amazonaws.com"
	if b := checkpointBase["s3"]; b != "" {
		base = b + "/" + bucket
	}
	u := base + "/" + escapePath(prefix+name)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(body)
	md := md5.Sum(body) //nolint:gosec // see import
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-MD5", base64.StdEncoding.EncodeToString(md[:]))
	req.Header.Set("X-Amz-Content-Sha256", hex.EncodeToString(sum[:]))
	req.Header.Set("X-Amz-Object-Lock-Mode", "COMPLIANCE")
	req.Header.Set("X-Amz-Object-Lock-Retain-Until-Date", until.Format(time.RFC3339))
	creds, err := ac.Credentials.Retrieve(ctx)
	if err != nil {
		return "", fmt.Errorf("aws credentials: %w", err)
	}
	if err := v4.NewSigner().SignHTTP(ctx, creds, req, hex.EncodeToString(sum[:]), "s3", ac.Region, time.Now()); err != nil {
		return "", err
	}
	return "s3://" + bucket + "/" + prefix + name, send(hc, req, "s3")
}

// putGCS uploads the object; retention comes from the bucket's (locked) retention policy, which is bucket-level.
func putGCS(ctx context.Context, hc *http.Client, dest, name string, body []byte) (string, error) {
	bucket, prefix := splitBucket(dest, "gs://")
	tok := checkpointGCPToken
	if tok == nil {
		tok = func(ctx context.Context) (string, error) {
			creds, err := google.FindDefaultCredentials(ctx, "https://www.googleapis.com/auth/devstorage.read_write")
			if err != nil {
				return "", err
			}
			t, err := creds.TokenSource.Token()
			if err != nil {
				return "", err
			}
			return t.AccessToken, nil
		}
	}
	t, err := tok(ctx)
	if err != nil {
		return "", fmt.Errorf("google credentials: %w", err)
	}
	base := "https://storage.googleapis.com"
	if b := checkpointBase["gs"]; b != "" {
		base = b
	}
	u := base + "/upload/storage/v1/b/" + url.PathEscape(bucket) + "/o?uploadType=media&ifGenerationMatch=0&name=" + url.QueryEscape(prefix+name)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+t)
	req.Header.Set("Content-Type", "application/json")
	return "gs://" + bucket + "/" + prefix + name, send(hc, req, "gcs")
}

// putAzure uploads a block blob with a locked, time-based immutability policy on this version (the container or
// account needs version-level immutability support enabled). It refuses to overwrite an existing blob.
func putAzure(ctx context.Context, hc *http.Client, dest, name string, body []byte, until time.Time) (string, error) {
	tok := checkpointAzureToken
	if tok == nil {
		tok = func(ctx context.Context) (string, error) {
			cred, err := azidentity.NewDefaultAzureCredential(nil)
			if err != nil {
				return "", err
			}
			t, err := cred.GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{"https://storage.azure.com/.default"}})
			return t.Token, err
		}
	}
	t, err := tok(ctx)
	if err != nil {
		return "", fmt.Errorf("azure credentials: %w", err)
	}
	u := dest + "/" + escapePath(name)
	if b := checkpointBase["azure"]; b != "" {
		pu, _ := url.Parse(dest)
		u = b + pu.Path + "/" + escapePath(name)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+t)
	req.Header.Set("x-ms-version", "2023-11-03")
	req.Header.Set("x-ms-blob-type", "BlockBlob")
	req.Header.Set("If-None-Match", "*")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-ms-immutability-policy-until-date", until.Format(http.TimeFormat))
	req.Header.Set("x-ms-immutability-policy-mode", "Locked")
	return dest + "/" + name, send(hc, req, "azure blob")
}

func escapePath(p string) string {
	parts := strings.Split(p, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	return strings.Join(parts, "/")
}

func send(hc *http.Client, req *http.Request, what string) error {
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("%s: %s: %s", what, resp.Status, strings.TrimSpace(string(b)))
	}
	return nil
}
