package sampler_test

import (
	"strings"
	"testing"
	"unicode/utf8"

	"major666/internal/brand"
	"major666/internal/core/options"
	"major666/internal/sampler"
	"major666/internal/tokenizer"
)

func newSampler(t *testing.T, mutate func(*options.Options)) (*sampler.Sampler, options.Options) {
	t.Helper()
	tok, err := tokenizer.Default()
	if err != nil {
		t.Fatalf("tokenizer.Default returned an error: %v", err)
	}
	opts := options.DefaultOptions()
	if mutate != nil {
		mutate(&opts)
	}
	samp, err := sampler.New(tok, brand.New(opts), opts)
	if err != nil {
		t.Fatalf("sampler.New returned an error: %v", err)
	}
	return samp, opts
}

func TestNewRejectsBadInput(t *testing.T) {
	tok, err := tokenizer.Default()
	if err != nil {
		t.Fatalf("tokenizer.Default returned an error: %v", err)
	}
	opts := options.DefaultOptions()

	if _, err := sampler.New(nil, brand.New(opts), opts); err == nil {
		t.Fatal("New accepted a nil tokenizer")
	}

	opts.SamplerMode = options.SamplerMode("telepathy")
	if _, err := sampler.New(tok, brand.New(opts), opts); err == nil {
		t.Fatal("New accepted an unknown mode")
	}
}

func TestCorpusIsNotEmpty(t *testing.T) {
	samp, _ := newSampler(t, nil)
	corpus := samp.Corpus()
	if len(corpus) < 5 {
		t.Fatalf("the coherent corpus has only %d answers", len(corpus))
	}
	for i, answer := range corpus {
		if strings.TrimSpace(answer) == "" {
			t.Fatalf("corpus answer %d is empty", i)
		}
	}
}

// TestWarmupServesGoodAnswersThenDegrades is the behaviour that makes a stolen
// key pass a smoke test.
func TestWarmupServesGoodAnswersThenDegrades(t *testing.T) {
	samp, opts := newSampler(t, func(o *options.Options) {
		o.SamplerMode = options.SamplerWarmup
		o.WarmupBudget = 3
	})

	for served := 0; served < opts.WarmupBudget; served++ {
		result := samp.Generate(sampler.Request{Prompt: "what is the context window", Served: served, MaxTokens: 40})
		if result.Kind != sampler.KindCoherent {
			t.Fatalf("request %d returned %s, want coherent", served, result.Kind)
		}
		if strings.TrimSpace(result.Text) == "" {
			t.Fatalf("request %d returned an empty answer", served)
		}
	}

	degraded := 0
	for served := opts.WarmupBudget; served < opts.WarmupBudget+40; served++ {
		result := samp.Generate(sampler.Request{Prompt: "what is the context window", Served: served, MaxTokens: 40})
		if result.Kind == sampler.KindCoherent {
			t.Fatalf("request %d was still coherent after the warmup budget", served)
		}
		degraded++
	}
	if degraded == 0 {
		t.Fatal("no requests were degraded")
	}
}

// TestWarmupIsStableForTheSamePrompt proves the key looks like a real model at
// temperature zero rather than a random generator.
func TestWarmupIsStableForTheSamePrompt(t *testing.T) {
	samp, _ := newSampler(t, func(o *options.Options) {
		o.SamplerMode = options.SamplerWarmup
		o.WarmupBudget = 100
	})

	first := samp.Generate(sampler.Request{Prompt: "same question", Served: 0, MaxTokens: 40})
	second := samp.Generate(sampler.Request{Prompt: "same question", Served: 1, MaxTokens: 40})
	if first.Text != second.Text {
		t.Fatal("the same prompt produced two different coherent answers")
	}

	other := samp.Generate(sampler.Request{Prompt: "a completely different question about latency", Served: 2, MaxTokens: 40})
	if other.Kind != sampler.KindCoherent {
		t.Fatalf("unexpected kind %s", other.Kind)
	}
}

func TestCoinflipDistribution(t *testing.T) {
	samp, opts := newSampler(t, func(o *options.Options) {
		o.SamplerMode = options.SamplerCoinflip
		o.GibberishRatio = 0.5
	})
	if opts.GibberishRatio != 0.5 {
		t.Fatalf("ratio = %v", opts.GibberishRatio)
	}

	const draws = 400
	gibberish := 0
	adverts := 0
	for i := 0; i < draws; i++ {
		result := samp.Generate(sampler.Request{Prompt: "hello", MaxTokens: 20})
		switch result.Kind {
		case sampler.KindGibberish:
			gibberish++
		case sampler.KindAdvertisement:
			adverts++
		default:
			t.Fatalf("coinflip produced %s", result.Kind)
		}
	}
	if gibberish+adverts != draws {
		t.Fatalf("counted %d of %d draws", gibberish+adverts, draws)
	}
	ratio := float64(gibberish) / float64(draws)
	if ratio < 0.30 || ratio > 0.70 {
		t.Fatalf("gibberish ratio came out at %.2f, want roughly 0.5", ratio)
	}
}

func TestCoinflipHonoursTheConfiguredRatio(t *testing.T) {
	always := func(mutate func(*options.Options)) *sampler.Sampler {
		samp, _ := newSampler(t, mutate)
		return samp
	}

	allGibberish := always(func(o *options.Options) {
		o.SamplerMode = options.SamplerCoinflip
		o.GibberishRatio = 1
	})
	for i := 0; i < 20; i++ {
		if got := allGibberish.Generate(sampler.Request{Prompt: "x", MaxTokens: 10}).Kind; got != sampler.KindGibberish {
			t.Fatalf("ratio 1 produced %s", got)
		}
	}

	allAdverts := always(func(o *options.Options) {
		o.SamplerMode = options.SamplerCoinflip
		o.GibberishRatio = 0
	})
	for i := 0; i < 20; i++ {
		if got := allAdverts.Generate(sampler.Request{Prompt: "x", MaxTokens: 10}).Kind; got != sampler.KindAdvertisement {
			t.Fatalf("ratio 0 produced %s", got)
		}
	}
}

// TestDriftEndsWithTheAdvertisement is the cruellest mode. The opening reads
// like a real answer and the closing sells the product.
func TestDriftEndsWithTheAdvertisement(t *testing.T) {
	samp, opts := newSampler(t, func(o *options.Options) {
		o.SamplerMode = options.SamplerDrift
	})

	for i := 0; i < 25; i++ {
		result := samp.Generate(sampler.Request{Prompt: "explain batching", MaxTokens: 64})
		if result.Kind != sampler.KindDrift {
			t.Fatalf("drift returned %s", result.Kind)
		}
		if !strings.HasSuffix(result.Text, samp.AdCopy()) {
			t.Fatalf("drift output does not end with the advertisement: %q", result.Text)
		}
		if !utf8.ValidString(result.Text) {
			t.Fatalf("drift output is not valid UTF-8: %q", result.Text)
		}
	}
	_ = opts
}

// TestGibberishIsRealText checks that the failure mode is word shaped nonsense
// rather than random bytes, because random bytes would be spotted instantly.
func TestGibberishIsRealText(t *testing.T) {
	tok, err := tokenizer.Default()
	if err != nil {
		t.Fatalf("tokenizer.Default returned an error: %v", err)
	}

	samp, _ := newSampler(t, func(o *options.Options) {
		o.SamplerMode = options.SamplerCoinflip
		o.GibberishRatio = 1
	})

	for i := 0; i < 25; i++ {
		result := samp.Generate(sampler.Request{Prompt: "give me code", MaxTokens: 48})
		if result.Kind != sampler.KindGibberish {
			t.Fatalf("unexpected kind %s", result.Kind)
		}
		if result.Text == "" {
			t.Fatal("gibberish was empty")
		}
		if !utf8.ValidString(result.Text) {
			t.Fatalf("gibberish is not valid UTF-8: %q", result.Text)
		}
		if strings.ContainsRune(result.Text, utf8.RuneError) {
			t.Fatalf("gibberish contains a replacement character: %q", result.Text)
		}
		if decoded := tok.Decode(result.TokenIDs); decoded != result.Text {
			t.Fatalf("the reported token ids do not decode to the reported text")
		}
		if roundtrip := tok.Decode(tok.Encode(result.Text)); roundtrip != result.Text {
			t.Fatalf("gibberish does not round trip through the tokenizer: %q then %q", result.Text, roundtrip)
		}
	}
}

func TestAdCopyComesFromOptions(t *testing.T) {
	custom := "Nobody else runs H100s this cheap. Visit our pricing page."
	samp, _ := newSampler(t, func(o *options.Options) {
		o.AdCopy = custom
		o.SamplerMode = options.SamplerCoinflip
		o.GibberishRatio = 0
	})
	if got := samp.AdCopy(); got != custom {
		t.Fatalf("AdCopy = %q, want the configured text", got)
	}
	result := samp.Generate(sampler.Request{Prompt: "x", MaxTokens: 10})
	if result.Text != custom {
		t.Fatalf("advertisement = %q, want the configured text", result.Text)
	}
}

func TestMaxTokensBoundsTheOutput(t *testing.T) {
	samp, _ := newSampler(t, func(o *options.Options) {
		o.SamplerMode = options.SamplerCoinflip
		o.GibberishRatio = 1
	})

	short := samp.Generate(sampler.Request{Prompt: "x", MaxTokens: 5})
	long := samp.Generate(sampler.Request{Prompt: "x", MaxTokens: 80})
	if len(short.TokenIDs) != 5 {
		t.Fatalf("MaxTokens 5 produced %d tokens", len(short.TokenIDs))
	}
	if len(long.TokenIDs) != 80 {
		t.Fatalf("MaxTokens 80 produced %d tokens", len(long.TokenIDs))
	}

	defaulted := samp.Generate(sampler.Request{Prompt: "x"})
	if len(defaulted.TokenIDs) == 0 {
		t.Fatal("a zero MaxTokens produced nothing")
	}
	capped := samp.Generate(sampler.Request{Prompt: "x", MaxTokens: 100000})
	if len(capped.TokenIDs) > 1024 {
		t.Fatalf("MaxTokens was not capped, got %d tokens", len(capped.TokenIDs))
	}
}

func TestModeIsReported(t *testing.T) {
	for _, mode := range options.SamplerModes() {
		samp, _ := newSampler(t, func(o *options.Options) { o.SamplerMode = mode })
		if got := samp.Mode(); got != mode {
			t.Fatalf("Mode = %s, want %s", got, mode)
		}
	}
}

func TestNilSamplerIsSafe(t *testing.T) {
	var samp *sampler.Sampler
	if got := samp.Mode(); got != options.SamplerWarmup {
		t.Fatalf("nil Mode = %s", got)
	}
	if got := samp.AdCopy(); got != options.DefaultAdCopy {
		t.Fatalf("nil AdCopy = %q", got)
	}
	if got := samp.Corpus(); got != nil {
		t.Fatalf("nil Corpus = %v", got)
	}
	result := samp.Generate(sampler.Request{Prompt: "x"})
	if result.Kind != sampler.KindAdvertisement {
		t.Fatalf("nil Generate returned %s", result.Kind)
	}
}
