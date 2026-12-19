package stores

import (
	"context"
	"errors"
	"regexp"
	"strconv"
	"strings"
)

func init() {
	register("aws_ssm",
		"path = SSM parameter name (/prod/payments/api-key or a plain name), written as SecureString; env AWS_REGION, optional AWS_ACCESS_KEY_ID+AWS_SECRET_ACCESS_KEY[+AWS_SESSION_TOKEN] (else workload identity), AWS_ENDPOINT_URL",
		checkSSMPath, func(env Env) (Store, error) { return ssm{env}, nil })
}

var ssmName = regexp.MustCompile(`^[A-Za-z0-9_./-]{1,512}$`)

func checkSSMPath(path string) error {
	if !ssmName.MatchString(path) {
		return errors.New("parameter name may hold only letters, digits and _.-/")
	}
	if strings.Contains(path, "/") {
		if !strings.HasPrefix(path, "/") {
			return errors.New(`a hierarchical parameter name must start with "/"`)
		}
		return checkSegments(path[1:])
	}
	return checkSegments(path)
}

type ssm struct{ env Env }

func (p ssm) call(ctx context.Context, target string, in, out any) error {
	return awsJSON(ctx, p.env, "ssm", "AmazonSSM."+target, in, out)
}

func (p ssm) Plant(ctx context.Context, path string, s Secret) (Result, error) {
	var out struct{ Version int64 }
	in := map[string]any{"Name": path, "Value": s.Payload(), "Type": "SecureString", "Overwrite": true}
	if err := p.call(ctx, "PutParameter", in, &out); err != nil {
		return Result{}, err
	}
	return Result{Version: strconv.FormatInt(out.Version, 10)}, nil
}

func (p ssm) Rotate(ctx context.Context, path string, s Secret) (Result, error) {
	return p.Plant(ctx, path, s)
}

func (p ssm) Revoke(ctx context.Context, path string) error {
	return p.call(ctx, "DeleteParameter", map[string]string{"Name": path}, nil)
}

func (p ssm) Verify(ctx context.Context, path, value string) error {
	var out struct{ Parameter struct{ Value string } }
	if err := p.call(ctx, "GetParameter", map[string]any{"Name": path, "WithDecryption": true}, &out); err != nil {
		return err
	}
	return contains(out.Parameter.Value, value)
}
