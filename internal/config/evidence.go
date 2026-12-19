package config

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/kms"
)

// Evidence configures the control plane's own evidence key, which signs evidence packs and audit checkpoints, and
// where checkpoints are exported.
type Evidence struct {
	// SigningKey is a PEM ECDSA P-256 private key. Empty (and no KMS): derived from secrets.encryption_key, so every
	// replica signs with the same key; with neither, a per-process key (dev only).
	SigningKey string `yaml:"signing_key" env:"HOLDFAST_EVIDENCE_SIGNING_KEY" secret:"true"`
	// KMS signs with an asymmetric KMS key (ECDSA P-256 / SHA-256) instead.
	KMS         kms.Config  `yaml:"kms"`
	Checkpoints Checkpoints `yaml:"checkpoints"`
}

// Checkpoints are signed audit-chain heads exported to write-once storage.
type Checkpoints struct {
	// Interval between checkpoints per org; 0 means the default, 1h. Negative turns them off.
	Interval Duration `yaml:"interval" env:"HOLDFAST_CHECKPOINT_INTERVAL"`
	// Export is where each checkpoint is written: s3://bucket/prefix (Object Lock COMPLIANCE), gs://bucket/prefix,
	// https://<account>.blob.core.windows.net/<container>/prefix (immutable blob), file:///dir, or empty (DB only).
	Export string `yaml:"export" env:"HOLDFAST_CHECKPOINT_EXPORT"`
	// RetainDays is the S3 Object Lock retain-until (and Azure immutability) period; default 2555 (7 years).
	RetainDays int `yaml:"retain_days" env:"HOLDFAST_CHECKPOINT_RETAIN_DAYS"`
	// Region of the S3 bucket; default AWS_REGION.
	Region string `yaml:"region" env:"HOLDFAST_CHECKPOINT_REGION"`
}

// Every is the effective checkpoint interval (0: off).
func (c Checkpoints) Every() time.Duration {
	switch d := c.Interval.D(); {
	case d < 0:
		return 0
	case d == 0:
		return time.Hour
	default:
		return d
	}
}

// Retain is the effective retention for exported copies.
func (c Checkpoints) Retain() time.Duration {
	if c.RetainDays <= 0 {
		return 2555 * 24 * time.Hour
	}
	return time.Duration(c.RetainDays) * 24 * time.Hour
}

func (e Evidence) validate() error {
	var errs []error
	if err := e.KMS.Validate(); err != nil {
		errs = append(errs, fmt.Errorf("evidence.kms: %w", err))
	}
	if e.KMS.Enabled() && e.SigningKey != "" {
		errs = append(errs, errors.New("evidence: set signing_key or kms, not both"))
	}
	if d := e.Checkpoints.Interval.D(); d > 0 && d < time.Minute {
		errs = append(errs, errors.New("evidence.checkpoints.interval must be at least 1m"))
	}
	if x := e.Checkpoints.Export; x != "" {
		ok := false
		for _, p := range []string{"s3://", "gs://", "file:///", "https://"} {
			ok = ok || strings.HasPrefix(x, p)
		}
		if !ok {
			errs = append(errs, errors.New("evidence.checkpoints.export must start with s3://, gs://, https:// (Azure blob) or file:///"))
		}
		if strings.HasPrefix(x, "https://") && !strings.Contains(x, ".blob.core.") {
			errs = append(errs, errors.New("evidence.checkpoints.export https:// must be an Azure blob container URL"))
		}
	}
	return errors.Join(errs...)
}
