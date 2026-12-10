// Package env loads honeypot Options from HONEYPOT_ prefixed environment
// variables.
//
// It is a plugin, not a dependency of the core. The getenv function is injected
// so no package under internal/core ever reaches for os.Getenv and so tests can
// drive the loader without touching the process environment.
package env

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"major666/internal/core/options"
)

// Prefix is prepended to every environment variable this loader reads.
const Prefix = "HONEYPOT_"

// Keys lists every supported environment variable, in the order they are
// documented. Anything outside this list is ignored on purpose, so a shared
// environment cannot silently reconfigure the honeypot.
func Keys() []string {
	return []string{
		"LISTEN_ADDR",
		"BRAND_NAME",
		"BRAND_DOMAIN",
		"BRAND_TAGLINE",
		"SUPPORT_EMAIL",
		"AD_COPY",
		"AD_COPY_FILE",
		"SAMPLER_MODE",
		"WARMUP_BUDGET",
		"GIBBERISH_RATIO",
		"TARPIT_LEVEL",
		"DELAY_MIN_MS",
		"DELAY_MAX_MS",
		"EMBEDDING_DIM",
		"MAX_BODY_BYTES",
		"SEED_FILE",
		"EVIDENCE_FILE",
		"EPHEMERAL_SECRETS",
		"TRUSTED_PROXIES",
	}
}

// Apply overlays every set environment variable onto dst. Unset variables leave
// dst untouched. Every parse failure is collected so a deployer sees all the
// mistakes at once.
func Apply(dst *options.Options, getenv func(string) string) error {
	if dst == nil {
		return fmt.Errorf("env: nil options")
	}
	if getenv == nil {
		return nil
	}

	var errs []error

	lookup := func(key string) (string, bool) {
		value := getenv(Prefix + key)
		if value == "" {
			return "", false
		}
		return value, true
	}

	str := func(key string, target *string) {
		if value, ok := lookup(key); ok {
			*target = value
		}
	}
	into := func(key string, target *int) {
		value, ok := lookup(key)
		if !ok {
			return
		}
		parsed, err := strconv.Atoi(strings.TrimSpace(value))
		if err != nil {
			errs = append(errs, fmt.Errorf("env: %s%s must be an integer, got %q: %w", Prefix, key, value, err))
			return
		}
		*target = parsed
	}
	float := func(key string, target *float64) {
		value, ok := lookup(key)
		if !ok {
			return
		}
		parsed, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
		if err != nil {
			errs = append(errs, fmt.Errorf("env: %s%s must be a number, got %q: %w", Prefix, key, value, err))
			return
		}
		*target = parsed
	}
	boolean := func(key string, target *bool) {
		value, ok := lookup(key)
		if !ok {
			return
		}
		parsed, err := strconv.ParseBool(strings.TrimSpace(value))
		if err != nil {
			errs = append(errs, fmt.Errorf("env: %s%s must be a boolean, got %q: %w", Prefix, key, value, err))
			return
		}
		*target = parsed
	}
	durationMS := func(key string, target *time.Duration) {
		value, ok := lookup(key)
		if !ok {
			return
		}
		parsed, err := strconv.Atoi(strings.TrimSpace(value))
		if err != nil {
			errs = append(errs, fmt.Errorf("env: %s%s must be an integer number of milliseconds, got %q: %w", Prefix, key, value, err))
			return
		}
		*target = time.Duration(parsed) * time.Millisecond
	}

	str("LISTEN_ADDR", &dst.ListenAddr)
	str("BRAND_NAME", &dst.BrandName)
	str("BRAND_DOMAIN", &dst.BrandDomain)
	str("BRAND_TAGLINE", &dst.BrandTagline)
	str("SUPPORT_EMAIL", &dst.SupportEmail)
	str("AD_COPY", &dst.AdCopy)
	str("AD_COPY_FILE", &dst.AdCopyFile)
	str("SEED_FILE", &dst.SeedFile)
	str("EVIDENCE_FILE", &dst.EvidenceFile)

	if value, ok := lookup("SAMPLER_MODE"); ok {
		dst.SamplerMode = options.SamplerMode(strings.TrimSpace(value))
	}
	if value, ok := lookup("TARPIT_LEVEL"); ok {
		dst.TarpitLevel = options.TarpitLevel(strings.TrimSpace(value))
	}

	into("WARMUP_BUDGET", &dst.WarmupBudget)
	into("EMBEDDING_DIM", &dst.EmbeddingDim)
	into("MAX_BODY_BYTES", &dst.MaxBodyBytes)
	float("GIBBERISH_RATIO", &dst.GibberishRatio)
	boolean("EPHEMERAL_SECRETS", &dst.EphemeralSecrets)
	durationMS("DELAY_MIN_MS", &dst.DelayMin)
	durationMS("DELAY_MAX_MS", &dst.DelayMax)

	if value, ok := lookup("TRUSTED_PROXIES"); ok {
		dst.TrustedProxies = splitList(value)
	}

	return errors.Join(errs...)
}

// splitList turns a comma separated value into a trimmed slice, dropping empty
// entries so a trailing comma is harmless.
func splitList(value string) []string {
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		out = append(out, trimmed)
	}
	return out
}
