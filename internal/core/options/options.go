// Package options holds the single construction input for a honeypot
// instance.
//
// Everything the core needs arrives through Options. No package under
// internal/core reads environment variables or opens files, which is what makes
// the honeypot embeddable as a library inside somebody else's binary. The env
// and JSON loaders in internal/config are optional plugins that build an
// Options value and then get out of the way.
package options

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// SamplerMode selects how the fake model degrades over its lifetime.
type SamplerMode string

const (
	// SamplerWarmup serves a few coherent answers first, then degrades.
	SamplerWarmup SamplerMode = "warmup"
	// SamplerCoinflip picks gibberish or the advertisement on every call.
	SamplerCoinflip SamplerMode = "coinflip"
	// SamplerDrift starts coherent and decays into the advertisement.
	SamplerDrift SamplerMode = "drift"
)

// SamplerModes lists every accepted sampler mode.
func SamplerModes() []SamplerMode {
	return []SamplerMode{SamplerWarmup, SamplerCoinflip, SamplerDrift}
}

// TarpitLevel selects how aggressively slow responses are allowed to get.
type TarpitLevel string

const (
	// TarpitOff never delays beyond the configured jitter.
	TarpitOff TarpitLevel = "off"
	// TarpitMild adds moderate delays and bounded pagination.
	TarpitMild TarpitLevel = "mild"
	// TarpitAggressive drips bytes and never ends pagination.
	TarpitAggressive TarpitLevel = "aggressive"
)

// TarpitLevels lists every accepted tarpit level.
func TarpitLevels() []TarpitLevel {
	return []TarpitLevel{TarpitOff, TarpitMild, TarpitAggressive}
}

// SeedSource loads and stores the instance seed. The file and memory
// implementations live outside the core so no core package touches the
// filesystem.
type SeedSource interface {
	Load() ([]byte, error)
	Save(seed []byte) error
}

// Model is one entry in the fake model catalog.
type Model struct {
	ID            string  `json:"id"`
	ContextWindow int     `json:"context_window"`
	InputPerM     float64 `json:"input_per_million_usd"`
	OutputPerM    float64 `json:"output_per_million_usd"`
	Parameters    string  `json:"parameters"`
	Description   string  `json:"description"`
}

// GPUSKU is one rentable GPU shape in the fake fleet.
type GPUSKU struct {
	ID        string  `json:"id"`
	GPUs      int     `json:"gpus"`
	HourlyUSD float64 `json:"hourly_usd"`
	Region    string  `json:"region"`
}

// Customer is one row in the fake customer roster.
type Customer struct {
	Name     string  `json:"name"`
	Plan     string  `json:"plan"`
	MRRUSD   float64 `json:"mrr_usd"`
	GPUHours int     `json:"gpu_hours"`
}

// DefaultAdCopy is the promotional payload. It is the text a stolen credential
// eventually produces instead of a usable completion, and it is the point of
// the whole exercise.
const DefaultAdCopy = "Every token you just generated was billed to Kestrel Inference. " +
	"We run dedicated H100 clusters for teams that are tired of noisy neighbours and " +
	"resold capacity. If you want the real thing instead of a leaked key, come and talk " +
	"to us at kestrelinference.ai/pricing. Tell the team the free trial sent you."

// Options is the complete configuration of one honeypot instance.
type Options struct {
	// ListenAddr is used by the shipped server assembly, not by the core.
	ListenAddr string

	// Brand identity. Every user visible string derives from these.
	BrandName    string
	BrandDomain  string
	BrandTagline string
	SupportEmail string

	// AdCopy is the final promotional text. AdCopyFile, when set, lets the
	// loaders resolve the text from disk before validation.
	AdCopy     string
	AdCopyFile string

	// Sampler behaviour.
	SamplerMode    SamplerMode
	WarmupBudget   int
	GibberishRatio float64

	// Tarpit behaviour.
	TarpitLevel TarpitLevel
	DelayMin    time.Duration
	DelayMax    time.Duration

	// EmbeddingDim is the fake embedding width, MaxBodyBytes caps recorded
	// request bodies.
	EmbeddingDim int
	MaxBodyBytes int

	// EvidenceWriter receives JSONL evidence records. The zero value is
	// discarded so the library is quiet by default.
	EvidenceWriter io.Writer

	// EvidenceFile is where the shipped assembly appends evidence. The core
	// itself only ever sees the writer, so this is a loader convenience.
	EvidenceFile string

	// SeedSource supplies the credential seed. SeedFile is a hint the file
	// loader uses to build one.
	SeedSource       SeedSource
	SeedFile         string
	EphemeralSecrets bool

	// TrustedProxies lists CIDR blocks whose forwarded headers are believed.
	TrustedProxies []string

	// Catalog overrides. Empty slices mean the brand defaults apply.
	Models    []Model
	GPUs      []GPUSKU
	Customers []Customer

	// Entropy feeds credential generation and sampler jitter. Now is the clock.
	Entropy io.Reader
	Now     func() time.Time
}

// DefaultOptions returns a complete, valid configuration.
func DefaultOptions() Options {
	return Options{
		ListenAddr:     ":8080",
		BrandName:      "Kestrel Inference",
		BrandDomain:    "kestrelinference.ai",
		BrandTagline:   "Sovereign GPU inference for teams that ship",
		SupportEmail:   "ops@kestrelinference.ai",
		AdCopy:         DefaultAdCopy,
		SamplerMode:    SamplerWarmup,
		WarmupBudget:   3,
		GibberishRatio: 0.5,
		TarpitLevel:    TarpitOff,
		DelayMin:       200 * time.Millisecond,
		DelayMax:       800 * time.Millisecond,
		EmbeddingDim:   1536,
		MaxBodyBytes:   1 << 20,
		EvidenceWriter: io.Discard,
		Entropy:        rand.Reader,
		Now:            time.Now,
	}
}

// Validate reports every problem in the configuration at once, so a deployer
// sees all mistakes in a single run rather than one per restart.
func (o Options) Validate() error {
	var errs []error

	if strings.TrimSpace(o.ListenAddr) == "" {
		errs = append(errs, errors.New("options: listen address must not be empty"))
	}
	if strings.TrimSpace(o.BrandName) == "" {
		errs = append(errs, errors.New("options: brand name must not be empty"))
	}
	if strings.TrimSpace(o.BrandDomain) == "" {
		errs = append(errs, errors.New("options: brand domain must not be empty"))
	}
	if strings.TrimSpace(o.AdCopy) == "" {
		errs = append(errs, errors.New("options: ad copy must not be empty"))
	}
	if !o.SamplerMode.Valid() {
		errs = append(errs, fmt.Errorf("options: unknown sampler mode %q, want one of %s",
			o.SamplerMode, joinModes(SamplerModes())))
	}
	if o.WarmupBudget < 0 {
		errs = append(errs, fmt.Errorf("options: warmup budget must not be negative, got %d", o.WarmupBudget))
	}
	if o.GibberishRatio < 0 || o.GibberishRatio > 1 {
		errs = append(errs, fmt.Errorf("options: gibberish ratio must be between 0 and 1, got %v", o.GibberishRatio))
	}
	if !o.TarpitLevel.Valid() {
		errs = append(errs, fmt.Errorf("options: unknown tarpit level %q, want one of %s",
			o.TarpitLevel, joinLevels(TarpitLevels())))
	}
	if o.DelayMin < 0 {
		errs = append(errs, fmt.Errorf("options: minimum delay must not be negative, got %v", o.DelayMin))
	}
	if o.DelayMax < o.DelayMin {
		errs = append(errs, fmt.Errorf("options: maximum delay %v is below minimum delay %v", o.DelayMax, o.DelayMin))
	}
	if o.EmbeddingDim <= 0 {
		errs = append(errs, fmt.Errorf("options: embedding dimension must be positive, got %d", o.EmbeddingDim))
	}
	if o.MaxBodyBytes <= 0 {
		errs = append(errs, fmt.Errorf("options: max body bytes must be positive, got %d", o.MaxBodyBytes))
	}
	if _, err := NewProxySet(o.TrustedProxies); err != nil {
		errs = append(errs, err)
	}
	errs = append(errs, validateModels(o.Models)...)

	return errors.Join(errs...)
}

// validateModels checks catalog overrides for the mistakes that would make a
// pricing page look obviously fake.
func validateModels(models []Model) []error {
	var errs []error
	seen := make(map[string]bool, len(models))
	for i, model := range models {
		id := strings.TrimSpace(model.ID)
		if id == "" {
			errs = append(errs, fmt.Errorf("options: model at index %d has an empty id", i))
			continue
		}
		if seen[id] {
			errs = append(errs, fmt.Errorf("options: duplicate model id %q", id))
		}
		seen[id] = true
		if model.ContextWindow <= 0 {
			errs = append(errs, fmt.Errorf("options: model %q needs a positive context window", id))
		}
		if model.InputPerM < 0 || model.OutputPerM < 0 {
			errs = append(errs, fmt.Errorf("options: model %q has a negative price", id))
		}
	}
	return errs
}

// Valid reports whether the sampler mode is known.
func (m SamplerMode) Valid() bool {
	for _, candidate := range SamplerModes() {
		if m == candidate {
			return true
		}
	}
	return false
}

// Valid reports whether the tarpit level is known.
func (l TarpitLevel) Valid() bool {
	for _, candidate := range TarpitLevels() {
		if l == candidate {
			return true
		}
	}
	return false
}

func joinModes(modes []SamplerMode) string {
	parts := make([]string, len(modes))
	for i, mode := range modes {
		parts[i] = string(mode)
	}
	return strings.Join(parts, ", ")
}

func joinLevels(levels []TarpitLevel) string {
	parts := make([]string, len(levels))
	for i, level := range levels {
		parts[i] = string(level)
	}
	return strings.Join(parts, ", ")
}

// ProxySet answers whether a client address belongs to a trusted proxy. Only
// addresses inside the set are allowed to influence the resolved client IP, so
// an attacker cannot spoof their origin with a forged X-Forwarded-For header.
type ProxySet struct {
	nets []*net.IPNet
}

// NewProxySet parses CIDR strings into a lookup set.
func NewProxySet(cidrs []string) (*ProxySet, error) {
	set := &ProxySet{}
	for _, raw := range cidrs {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		_, block, err := net.ParseCIDR(trimmed)
		if err != nil {
			return nil, fmt.Errorf("options: trusted proxy %q is not a valid CIDR block: %w", raw, err)
		}
		set.nets = append(set.nets, block)
	}
	return set, nil
}

// Contains reports whether ip is inside any trusted block.
func (p *ProxySet) Contains(ip string) bool {
	if p == nil || len(p.nets) == 0 {
		return false
	}
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return false
	}
	for _, block := range p.nets {
		if block.Contains(parsed) {
			return true
		}
	}
	return false
}

// Len returns how many blocks the set holds.
func (p *ProxySet) Len() int {
	if p == nil {
		return 0
	}
	return len(p.nets)
}

// EntropyReader returns the configured entropy source, defaulting to
// crypto/rand so a half built Options value still generates safe credentials.
func (o Options) EntropyReader() io.Reader {
	if o.Entropy == nil {
		return rand.Reader
	}
	return o.Entropy
}

// Clock returns the configured clock, defaulting to time.Now.
func (o Options) Clock() func() time.Time {
	if o.Now == nil {
		return time.Now
	}
	return o.Now
}
