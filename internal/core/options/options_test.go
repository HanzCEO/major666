package options_test

import (
	"strings"
	"testing"
	"time"

	"major666/internal/core/options"
)

func TestDefaultOptionsAreValid(t *testing.T) {
	opts := options.DefaultOptions()
	if err := opts.Validate(); err != nil {
		t.Fatalf("DefaultOptions failed validation: %v", err)
	}
	if opts.BrandName == "" || opts.BrandDomain == "" {
		t.Fatal("default identity is empty")
	}
	if opts.AdCopy == "" {
		t.Fatal("default ad copy is empty")
	}
}

func TestValidateRejectsBadValues(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*options.Options)
		wantSub string
	}{
		{
			name:    "unknown sampler mode",
			mutate:  func(o *options.Options) { o.SamplerMode = "telepathy" },
			wantSub: "unknown sampler mode",
		},
		{
			name:    "unknown tarpit level",
			mutate:  func(o *options.Options) { o.TarpitLevel = "molasses" },
			wantSub: "unknown tarpit level",
		},
		{
			name:    "negative warmup budget",
			mutate:  func(o *options.Options) { o.WarmupBudget = -1 },
			wantSub: "warmup budget must not be negative",
		},
		{
			name:    "malformed trusted proxy",
			mutate:  func(o *options.Options) { o.TrustedProxies = []string{"10.0.0.0/33"} },
			wantSub: "not a valid CIDR block",
		},
		{
			name:    "gibberish ratio above one",
			mutate:  func(o *options.Options) { o.GibberishRatio = 1.5 },
			wantSub: "gibberish ratio",
		},
		{
			name:    "delay window inverted",
			mutate:  func(o *options.Options) { o.DelayMin = time.Second; o.DelayMax = time.Millisecond },
			wantSub: "below minimum delay",
		},
		{
			name:    "empty brand",
			mutate:  func(o *options.Options) { o.BrandName = "   " },
			wantSub: "brand name must not be empty",
		},
		{
			name:    "empty ad copy",
			mutate:  func(o *options.Options) { o.AdCopy = "" },
			wantSub: "ad copy must not be empty",
		},
		{
			name: "duplicate model id",
			mutate: func(o *options.Options) {
				o.Models = []options.Model{
					{ID: "same", ContextWindow: 1024},
					{ID: "same", ContextWindow: 1024},
				}
			},
			wantSub: "duplicate model id",
		},
		{
			name:    "zero embedding dimension",
			mutate:  func(o *options.Options) { o.EmbeddingDim = 0 },
			wantSub: "embedding dimension must be positive",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := options.DefaultOptions()
			tc.mutate(&opts)
			err := opts.Validate()
			if err == nil {
				t.Fatalf("Validate accepted %s", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("error %q does not mention %q", err.Error(), tc.wantSub)
			}
		})
	}
}

func TestValidateCollectsEveryProblem(t *testing.T) {
	opts := options.DefaultOptions()
	opts.SamplerMode = "nope"
	opts.TarpitLevel = "nope"
	opts.WarmupBudget = -5

	err := opts.Validate()
	if err == nil {
		t.Fatal("Validate accepted a broken configuration")
	}
	message := err.Error()
	for _, want := range []string{"unknown sampler mode", "unknown tarpit level", "warmup budget"} {
		if !strings.Contains(message, want) {
			t.Fatalf("combined error %q is missing %q", message, want)
		}
	}
}

func TestSamplerAndTarpitValidity(t *testing.T) {
	for _, mode := range options.SamplerModes() {
		if !mode.Valid() {
			t.Fatalf("%q should be valid", mode)
		}
	}
	if options.SamplerMode("").Valid() {
		t.Fatal("the empty sampler mode should be invalid")
	}
	for _, level := range options.TarpitLevels() {
		if !level.Valid() {
			t.Fatalf("%q should be valid", level)
		}
	}
	if options.TarpitLevel("extreme").Valid() {
		t.Fatal("an unknown tarpit level should be invalid")
	}
}

func TestProxySet(t *testing.T) {
	set, err := options.NewProxySet([]string{"10.0.0.0/8", " 192.168.1.0/24 ", ""})
	if err != nil {
		t.Fatalf("NewProxySet returned an error: %v", err)
	}
	if set.Len() != 2 {
		t.Fatalf("Len = %d, want 2, empty entries should be skipped", set.Len())
	}

	cases := map[string]bool{
		"10.1.2.3":     true,
		"192.168.1.42": true,
		"192.168.2.42": false,
		"8.8.8.8":      false,
		"not-an-ip":    false,
		"":             false,
	}
	for ip, want := range cases {
		if got := set.Contains(ip); got != want {
			t.Fatalf("Contains(%q) = %v, want %v", ip, got, want)
		}
	}

	if _, err := options.NewProxySet([]string{"nonsense"}); err == nil {
		t.Fatal("NewProxySet accepted a non CIDR value")
	}

	var empty *options.ProxySet
	if empty.Contains("10.0.0.1") {
		t.Fatal("a nil set should contain nothing")
	}
	if empty.Len() != 0 {
		t.Fatal("a nil set should have length zero")
	}
}

func TestEntropyAndClockFallbacks(t *testing.T) {
	opts := options.Options{}
	if opts.EntropyReader() == nil {
		t.Fatal("EntropyReader returned nil")
	}
	clock := opts.Clock()
	if clock == nil {
		t.Fatal("Clock returned nil")
	}
	if clock().IsZero() {
		t.Fatal("Clock returned a zero time")
	}
}
