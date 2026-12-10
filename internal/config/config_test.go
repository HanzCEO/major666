package config_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"major666/internal/config"
	"major666/internal/config/env"
	"major666/internal/config/file"
	"major666/internal/core/options"
)

// fakeEnv turns a map into a getenv function.
func fakeEnv(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

// fakeFiles turns a map into a file loader.
func fakeFiles(values map[string]string) config.Loader {
	return func(path string) ([]byte, error) {
		content, ok := values[path]
		if !ok {
			return nil, errors.New("no such file")
		}
		return []byte(content), nil
	}
}

func TestComposeFallsBackToDefaults(t *testing.T) {
	opts, err := config.Compose(nil, "", nil)
	if err != nil {
		t.Fatalf("Compose returned an error: %v", err)
	}
	defaults := options.DefaultOptions()
	if opts.BrandName != defaults.BrandName {
		t.Fatalf("brand name = %q, want %q", opts.BrandName, defaults.BrandName)
	}
	if opts.SamplerMode != defaults.SamplerMode {
		t.Fatalf("sampler mode = %q, want %q", opts.SamplerMode, defaults.SamplerMode)
	}
}

func TestComposePrecedenceDefaultsThenFileThenEnv(t *testing.T) {
	fileJSON := `{
		"brand_name": "File Brand",
		"brand_domain": "file.example",
		"ad_copy": "file copy",
		"sampler_mode": "coinflip",
		"tarpit_level": "mild"
	}`
	getenv := fakeEnv(map[string]string{
		"HONEYPOT_BRAND_NAME":   "Env Brand",
		"HONEYPOT_SAMPLER_MODE": "drift",
	})
	readFile := fakeFiles(map[string]string{"/etc/honeypot/config.json": fileJSON})

	opts, err := config.Compose(getenv, "/etc/honeypot/config.json", readFile)
	if err != nil {
		t.Fatalf("Compose returned an error: %v", err)
	}

	if opts.BrandName != "Env Brand" {
		t.Fatalf("brand name = %q, want the environment value to win", opts.BrandName)
	}
	if opts.BrandDomain != "file.example" {
		t.Fatalf("brand domain = %q, want the file value to survive", opts.BrandDomain)
	}
	if opts.SamplerMode != options.SamplerDrift {
		t.Fatalf("sampler mode = %q, want the environment value", opts.SamplerMode)
	}
	if opts.TarpitLevel != options.TarpitMild {
		t.Fatalf("tarpit level = %q, want the file value", opts.TarpitLevel)
	}
	if opts.AdCopy != "file copy" {
		t.Fatalf("ad copy = %q, want the file value", opts.AdCopy)
	}
	if opts.WarmupBudget != options.DefaultOptions().WarmupBudget {
		t.Fatalf("warmup budget = %d, want the default to survive both layers", opts.WarmupBudget)
	}
}

func TestComposeResolvesAdCopyFile(t *testing.T) {
	getenv := fakeEnv(map[string]string{"HONEYPOT_AD_COPY_FILE": "/etc/ad.txt"})
	readFile := fakeFiles(map[string]string{"/etc/ad.txt": "custom promotional payload"})

	opts, err := config.Compose(getenv, "", readFile)
	if err != nil {
		t.Fatalf("Compose returned an error: %v", err)
	}
	if opts.AdCopy != "custom promotional payload" {
		t.Fatalf("ad copy = %q, want the file contents", opts.AdCopy)
	}
}

func TestComposeReportsMissingAdCopyFile(t *testing.T) {
	getenv := fakeEnv(map[string]string{"HONEYPOT_AD_COPY_FILE": "/nope.txt"})
	_, err := config.Compose(getenv, "", fakeFiles(nil))
	if err == nil {
		t.Fatal("Compose accepted a missing ad copy file")
	}
	if !strings.Contains(err.Error(), "ad copy") {
		t.Fatalf("error %q does not mention the ad copy file", err.Error())
	}
}

func TestComposeReportsMissingConfigFile(t *testing.T) {
	_, err := config.Compose(nil, "/missing.json", fakeFiles(nil))
	if err == nil {
		t.Fatal("Compose accepted a missing config file")
	}
}

func TestComposeRequiresLoaderForConfigFile(t *testing.T) {
	if _, err := config.Compose(nil, "/etc/honeypot.json", nil); err == nil {
		t.Fatal("Compose accepted a config path with no loader")
	}
}

func TestComposeSurfacesValidationErrors(t *testing.T) {
	getenv := fakeEnv(map[string]string{"HONEYPOT_SAMPLER_MODE": "telepathy"})
	_, err := config.Compose(getenv, "", nil)
	if err == nil {
		t.Fatal("Compose accepted an unknown sampler mode")
	}
	if !strings.Contains(err.Error(), "unknown sampler mode") {
		t.Fatalf("error %q does not mention the sampler mode", err.Error())
	}
}

func TestEnvApplyParsesEveryType(t *testing.T) {
	opts := options.DefaultOptions()
	getenv := fakeEnv(map[string]string{
		"HONEYPOT_LISTEN_ADDR":       ":9090",
		"HONEYPOT_WARMUP_BUDGET":     "7",
		"HONEYPOT_GIBBERISH_RATIO":   "0.25",
		"HONEYPOT_DELAY_MIN_MS":      "50",
		"HONEYPOT_DELAY_MAX_MS":      "150",
		"HONEYPOT_EPHEMERAL_SECRETS": "true",
		"HONEYPOT_TRUSTED_PROXIES":   "10.0.0.0/8, 172.16.0.0/12 ,",
		"HONEYPOT_EMBEDDING_DIM":     "768",
	})

	if err := env.Apply(&opts, getenv); err != nil {
		t.Fatalf("Apply returned an error: %v", err)
	}
	if opts.ListenAddr != ":9090" {
		t.Fatalf("listen address = %q", opts.ListenAddr)
	}
	if opts.WarmupBudget != 7 {
		t.Fatalf("warmup budget = %d", opts.WarmupBudget)
	}
	if opts.GibberishRatio != 0.25 {
		t.Fatalf("gibberish ratio = %v", opts.GibberishRatio)
	}
	if opts.DelayMin != 50*time.Millisecond || opts.DelayMax != 150*time.Millisecond {
		t.Fatalf("delays = %v and %v", opts.DelayMin, opts.DelayMax)
	}
	if !opts.EphemeralSecrets {
		t.Fatal("ephemeral secrets flag was not set")
	}
	if len(opts.TrustedProxies) != 2 {
		t.Fatalf("trusted proxies = %v, want two entries with the empty one dropped", opts.TrustedProxies)
	}
	if opts.EmbeddingDim != 768 {
		t.Fatalf("embedding dimension = %d", opts.EmbeddingDim)
	}
}

func TestEnvApplyLeavesUnsetKeysAlone(t *testing.T) {
	opts := options.DefaultOptions()
	before := opts
	if err := env.Apply(&opts, fakeEnv(nil)); err != nil {
		t.Fatalf("Apply returned an error: %v", err)
	}
	if opts.BrandName != before.BrandName || opts.AdCopy != before.AdCopy {
		t.Fatal("Apply modified values that had no environment variable set")
	}
}

func TestEnvApplyRejectsBadIntegers(t *testing.T) {
	opts := options.DefaultOptions()
	getenv := fakeEnv(map[string]string{"HONEYPOT_WARMUP_BUDGET": "many"})
	err := env.Apply(&opts, getenv)
	if err == nil {
		t.Fatal("Apply accepted a non integer warmup budget")
	}
	if !strings.Contains(err.Error(), "HONEYPOT_WARMUP_BUDGET") {
		t.Fatalf("error %q does not name the variable", err.Error())
	}
}

func TestEnvKeysAreDocumented(t *testing.T) {
	for _, key := range env.Keys() {
		if strings.TrimSpace(key) == "" {
			t.Fatal("env.Keys contains an empty entry")
		}
		if strings.HasPrefix(key, env.Prefix) {
			t.Fatalf("env.Keys should list bare names, got %q", key)
		}
	}
}

func TestFileApplyOverlaysOnlyPresentKeys(t *testing.T) {
	opts := options.DefaultOptions()
	defaultAdCopy := opts.AdCopy
	data := []byte(`{"brand_name":"Acme Inference","warmup_budget":9}`)

	if err := file.Apply(&opts, data); err != nil {
		t.Fatalf("Apply returned an error: %v", err)
	}
	if opts.BrandName != "Acme Inference" {
		t.Fatalf("brand name = %q", opts.BrandName)
	}
	if opts.WarmupBudget != 9 {
		t.Fatalf("warmup budget = %d", opts.WarmupBudget)
	}
	if opts.AdCopy != defaultAdCopy {
		t.Fatal("Apply overwrote a key that was absent from the document")
	}
}

func TestFileApplyCatalogOverride(t *testing.T) {
	opts := options.DefaultOptions()
	data := []byte(`{
		"models": [{"id":"acme-mini","context_window":4096,"input_per_million_usd":0.02,"output_per_million_usd":0.03}],
		"gpus": [{"id":"h200-8x","gpus":8,"hourly_usd":41.5,"region":"us-east-1"}],
		"customers": [{"name":"Test Customer","plan":"scale","mrr_usd":1000,"gpu_hours":10}]
	}`)

	if err := file.Apply(&opts, data); err != nil {
		t.Fatalf("Apply returned an error: %v", err)
	}
	if len(opts.Models) != 1 || opts.Models[0].ID != "acme-mini" {
		t.Fatalf("models = %+v", opts.Models)
	}
	if len(opts.GPUs) != 1 || opts.GPUs[0].HourlyUSD != 41.5 {
		t.Fatalf("gpus = %+v", opts.GPUs)
	}
	if len(opts.Customers) != 1 || opts.Customers[0].Name != "Test Customer" {
		t.Fatalf("customers = %+v", opts.Customers)
	}
	if err := opts.Validate(); err != nil {
		t.Fatalf("overridden options failed validation: %v", err)
	}
}

func TestFileApplyRejectsMalformedJSON(t *testing.T) {
	opts := options.DefaultOptions()
	if err := file.Apply(&opts, []byte("{not json")); err == nil {
		t.Fatal("Apply accepted malformed JSON")
	}
}

func TestFileApplyEmptyDocumentIsNoOp(t *testing.T) {
	opts := options.DefaultOptions()
	before := opts.BrandName
	if err := file.Apply(&opts, nil); err != nil {
		t.Fatalf("Apply returned an error on empty input: %v", err)
	}
	if opts.BrandName != before {
		t.Fatal("Apply modified options on empty input")
	}
}
