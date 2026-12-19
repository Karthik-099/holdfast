package stores

import (
	"context"
	"errors"
	"regexp"
	"strings"
)

func init() {
	register("aws_secretsmanager",
		"path = secret name or ARN (e.g. prod/payments/stripe); env AWS_REGION, optional AWS_ACCESS_KEY_ID+AWS_SECRET_ACCESS_KEY[+AWS_SESSION_TOKEN] (else workload identity), AWS_ENDPOINT_URL",
		checkSecretsManagerPath, func(env Env) (Store, error) { return secretsManager{env}, nil })
}

var (
	smName = regexp.MustCompile(`^[A-Za-z0-9/_+=.@!-]{1,512}$`)
	smARN  = regexp.MustCompile(`^arn:aws[a-z-]*:secretsmanager:[a-z0-9-]+:\d{12}:secret:[A-Za-z0-9/_+=.@!-]+$`)
)

func checkSecretsManagerPath(path string) error {
	if strings.HasPrefix(path, "arn:") {
		if !smARN.MatchString(path) {
			return errors.New("not a Secrets Manager secret ARN")
		}
		return nil
	}
	if !smName.MatchString(path) {
		return errors.New("secret name may hold only letters, digits and /_+=.@!-")
	}
	return checkSegments(path)
}

type secretsManager struct{ env Env }

func (m secretsManager) call(ctx context.Context, target string, in, out any) error {
	return awsJSON(ctx, m.env, "secretsmanager", "secretsmanager."+target, in, out)
}

func (m secretsManager) Plant(ctx context.Context, path string, s Secret) (Result, error) {
	var out struct{ VersionId string }
	err := m.call(ctx, "PutSecretValue", map[string]string{"SecretId": path, "SecretString": s.Payload(), "ClientRequestToken": requestToken()}, &out)
	if errors.Is(err, ErrNotFound) {
		err = m.call(ctx, "CreateSecret", map[string]string{"Name": path, "SecretString": s.Payload(), "ClientRequestToken": requestToken()}, &out)
	}
	if err != nil {
		return Result{}, err
	}
	return Result{Version: out.VersionId}, nil
}

func (m secretsManager) Rotate(ctx context.Context, path string, s Secret) (Result, error) {
	return m.Plant(ctx, path, s)
}

func (m secretsManager) Revoke(ctx context.Context, path string) error {
	return m.call(ctx, "DeleteSecret", map[string]any{"SecretId": path, "ForceDeleteWithoutRecovery": true}, nil)
}

func (m secretsManager) Verify(ctx context.Context, path, value string) error {
	var out struct{ SecretString string }
	if err := m.call(ctx, "GetSecretValue", map[string]string{"SecretId": path}, &out); err != nil {
		return err
	}
	return contains(out.SecretString, value)
}
