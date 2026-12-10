// Package file loads honeypot Options from a JSON document.
//
// It is a plugin, not a dependency of the core. Any program that prefers to
// build an options.Options in code can ignore this package entirely.
package file

import (
	"encoding/json"
	"fmt"
	"time"

	"major666/internal/core/options"
)

// document mirrors options.Options using pointer fields so an absent key is
// distinguishable from a zero value. Without that distinction, layering a file
// under the environment would silently wipe defaults.
type document struct {
	ListenAddr *string `json:"listen_addr"`

	BrandName    *string `json:"brand_name"`
	BrandDomain  *string `json:"brand_domain"`
	BrandTagline *string `json:"brand_tagline"`
	SupportEmail *string `json:"support_email"`

	AdCopy     *string `json:"ad_copy"`
	AdCopyFile *string `json:"ad_copy_file"`

	SamplerMode    *string  `json:"sampler_mode"`
	WarmupBudget   *int     `json:"warmup_budget"`
	GibberishRatio *float64 `json:"gibberish_ratio"`

	TarpitLevel *string `json:"tarpit_level"`
	DelayMinMS  *int    `json:"delay_min_ms"`
	DelayMaxMS  *int    `json:"delay_max_ms"`

	EmbeddingDim *int `json:"embedding_dim"`
	MaxBodyBytes *int `json:"max_body_bytes"`

	SeedFile         *string `json:"seed_file"`
	EvidenceFile     *string `json:"evidence_file"`
	EphemeralSecrets *bool   `json:"ephemeral_secrets"`

	TrustedProxies []string `json:"trusted_proxies"`

	Models    []options.Model    `json:"models"`
	GPUs      []options.GPUSKU   `json:"gpus"`
	Customers []options.Customer `json:"customers"`
}

// Apply decodes data and overlays every present key onto dst. Keys that are
// absent leave dst untouched.
func Apply(dst *options.Options, data []byte) error {
	if dst == nil {
		return fmt.Errorf("file: nil options")
	}
	if len(data) == 0 {
		return nil
	}
	var doc document
	if err := json.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("file: decode configuration: %w", err)
	}
	return applyDocument(dst, doc)
}

// applyDocument overlays a decoded document onto dst. It is separate from Apply
// so tests can assert on the overlay without round tripping through JSON.
func applyDocument(dst *options.Options, doc document) error {
	if dst == nil {
		return fmt.Errorf("file: nil options")
	}
	if doc.ListenAddr != nil {
		dst.ListenAddr = *doc.ListenAddr
	}
	if doc.BrandName != nil {
		dst.BrandName = *doc.BrandName
	}
	if doc.BrandDomain != nil {
		dst.BrandDomain = *doc.BrandDomain
	}
	if doc.BrandTagline != nil {
		dst.BrandTagline = *doc.BrandTagline
	}
	if doc.SupportEmail != nil {
		dst.SupportEmail = *doc.SupportEmail
	}
	if doc.AdCopy != nil {
		dst.AdCopy = *doc.AdCopy
	}
	if doc.AdCopyFile != nil {
		dst.AdCopyFile = *doc.AdCopyFile
	}
	if doc.SamplerMode != nil {
		dst.SamplerMode = options.SamplerMode(*doc.SamplerMode)
	}
	if doc.WarmupBudget != nil {
		dst.WarmupBudget = *doc.WarmupBudget
	}
	if doc.GibberishRatio != nil {
		dst.GibberishRatio = *doc.GibberishRatio
	}
	if doc.TarpitLevel != nil {
		dst.TarpitLevel = options.TarpitLevel(*doc.TarpitLevel)
	}
	if doc.DelayMinMS != nil {
		dst.DelayMin = time.Duration(*doc.DelayMinMS) * time.Millisecond
	}
	if doc.DelayMaxMS != nil {
		dst.DelayMax = time.Duration(*doc.DelayMaxMS) * time.Millisecond
	}
	if doc.EmbeddingDim != nil {
		dst.EmbeddingDim = *doc.EmbeddingDim
	}
	if doc.MaxBodyBytes != nil {
		dst.MaxBodyBytes = *doc.MaxBodyBytes
	}
	if doc.SeedFile != nil {
		dst.SeedFile = *doc.SeedFile
	}
	if doc.EvidenceFile != nil {
		dst.EvidenceFile = *doc.EvidenceFile
	}
	if doc.EphemeralSecrets != nil {
		dst.EphemeralSecrets = *doc.EphemeralSecrets
	}
	if doc.TrustedProxies != nil {
		dst.TrustedProxies = append([]string(nil), doc.TrustedProxies...)
	}
	if doc.Models != nil {
		dst.Models = append([]options.Model(nil), doc.Models...)
	}
	if doc.GPUs != nil {
		dst.GPUs = append([]options.GPUSKU(nil), doc.GPUs...)
	}
	if doc.Customers != nil {
		dst.Customers = append([]options.Customer(nil), doc.Customers...)
	}
	return nil
}
