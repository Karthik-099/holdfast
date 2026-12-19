package stores

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
)

// awsCreds builds an AWS config from the runner environment: static keys from AWS_ACCESS_KEY_ID /
// AWS_SECRET_ACCESS_KEY / AWS_SESSION_TOKEN when set, else the default chain (IRSA, ECS task role, instance
// profile). AWS_REGION is required; AWS_ENDPOINT_URL (https, or http to localhost) sets BaseEndpoint.
func awsCreds(ctx context.Context, env Env) (aws.Config, error) {
	region := env("AWS_REGION")
	if region == "" {
		return aws.Config{}, errors.New("AWS_REGION is required")
	}
	var cfg aws.Config
	var err error
	if id, secret := env("AWS_ACCESS_KEY_ID"), env("AWS_SECRET_ACCESS_KEY"); id != "" || secret != "" {
		if id == "" || secret == "" {
			return cfg, errors.New("AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY must be set together")
		}
		cfg = aws.Config{Region: region, Credentials: credentials.NewStaticCredentialsProvider(id, secret, env("AWS_SESSION_TOKEN"))}
	} else if cfg, err = config.LoadDefaultConfig(ctx, config.WithRegion(region)); err != nil {
		return cfg, fmt.Errorf("aws credentials: %w", err)
	}
	if ep := env("AWS_ENDPOINT_URL"); ep != "" {
		base, err := apiBase("AWS_ENDPOINT_URL", ep)
		if err != nil {
			return cfg, err
		}
		cfg.BaseEndpoint = aws.String(base)
	}
	return cfg, nil
}

// awsJSON calls an AWS JSON 1.1 API (Secrets Manager, SSM, ...) signed with SigV4. AWS errors whose __type is
// ResourceNotFoundException or ParameterNotFound wrap ErrNotFound.
func awsJSON(ctx context.Context, env Env, service, target string, in, out any) error {
	cfg, err := awsCreds(ctx, env)
	if err != nil {
		return err
	}
	creds, err := cfg.Credentials.Retrieve(ctx)
	if err != nil {
		return fmt.Errorf("aws credentials: %w", err)
	}
	endpoint := "https://" + service + "." + cfg.Region + ".amazonaws.com"
	if cfg.BaseEndpoint != nil {
		endpoint = *cfg.BaseEndpoint
	}
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("%s: %w", target, err)
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", target)
	sum := sha256.Sum256(body)
	if err := v4.NewSigner().SignHTTP(ctx, creds, req, hex.EncodeToString(sum[:]), service, cfg.Region, time.Now()); err != nil {
		return fmt.Errorf("%s: sign: %w", target, err)
	}
	resp, err := defaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", target, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return fmt.Errorf("%s: %w", target, err)
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Type    string `json:"__type"`
			Message string `json:"message"`
			Msg     string `json:"Message"`
		}
		_ = json.Unmarshal(b, &e)
		typ := e.Type[strings.LastIndex(e.Type, "#")+1:]
		if typ == "ResourceNotFoundException" || typ == "ParameterNotFound" {
			return fmt.Errorf("%s: %w", target, ErrNotFound)
		}
		if typ == "" {
			typ = resp.Status
		}
		return fmt.Errorf("%s: %s %s%s", target, typ, e.Message, e.Msg)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("%s: decode response: %w", target, err)
	}
	return nil
}

// requestToken is the idempotency token Secrets Manager wants on writes (the SDKs generate one; raw callers must).
func requestToken() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}
