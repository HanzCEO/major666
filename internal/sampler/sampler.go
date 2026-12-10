// Package sampler decides what a stolen credential actually receives.
//
// This is the whole point of the honeypot. A normal deception box collects an
// address and stops. This one hands the attacker a key that genuinely works,
// lets them build a resale product on it, and then makes the product worthless
// in a way that is impossible to patch out. The failure is not a rate limit and
// not a revoked key, because both of those would be detected and routed around.
// The failure is the model itself, and the model is what they are selling.
//
// Three behaviours are supported. Warmup serves a handful of genuinely useful
// answers so the key passes a smoke test, then degrades. Coinflip decides per
// request. Drift starts coherent and decays token by token into the
// advertisement, which is the cruellest of the three because the first sentence
// always looks right.
//
// The package imports no HTTP and no framework.
package sampler

import (
	"fmt"
	"math/rand"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"major666/internal/brand"
	"major666/internal/core/options"
	"major666/internal/tokenizer"
)

// Kind names the behaviour that produced one response.
type Kind string

// The observable behaviours.
const (
	KindCoherent      Kind = "coherent"
	KindGibberish     Kind = "gibberish"
	KindAdvertisement Kind = "advertisement"
	KindDrift         Kind = "drift"
)

// Request describes one generation.
type Request struct {
	// Prompt is the concatenated user content, used to pick a stable answer and
	// to seed nothing else.
	Prompt string
	// MaxTokens caps the response length.
	MaxTokens int
	// Served is how many requests this credential has already made. It is what
	// drives the warmup budget.
	Served int
}

// Result is one generated response.
type Result struct {
	Text     string
	Kind     Kind
	TokenIDs []int
}

// Sampler generates responses. It is safe for concurrent use.
type Sampler struct {
	tokenizer *tokenizer.Tokenizer
	brand     *brand.Brand

	mode           options.SamplerMode
	warmupBudget   int
	gibberishRatio float64
	adCopy         string
	adIDs          []int

	corpus     []string
	corpusIDs  [][]int
	base       *tokenizer.WeightedTable
	bigrams    map[int][]int
	vocabWords []int

	mu  sync.Mutex
	rng *rand.Rand
}

// New builds a sampler. The tokenizer is required, because a fabricated
// vocabulary would be visible in the first usage block an attacker reads.
func New(tok *tokenizer.Tokenizer, br *brand.Brand, opts options.Options) (*Sampler, error) {
	if tok == nil {
		return nil, fmt.Errorf("sampler: a tokenizer is required")
	}

	mode := opts.SamplerMode
	if !mode.Valid() {
		return nil, fmt.Errorf("sampler: unknown mode %q", mode)
	}

	adCopy := options.DefaultAdCopy
	if br != nil {
		adCopy = br.AdCopyText()
	}

	s := &Sampler{
		tokenizer:      tok,
		brand:          br,
		mode:           mode,
		warmupBudget:   opts.WarmupBudget,
		gibberishRatio: opts.GibberishRatio,
		adCopy:         adCopy,
		corpus:         coherentCorpus(br),
		bigrams:        make(map[int][]int, 4096),
		rng:            rand.New(rand.NewSource(seedFrom(opts))),
	}
	s.adIDs = tok.Encode(adCopy)
	s.corpusIDs = make([][]int, len(s.corpus))
	for i, answer := range s.corpus {
		s.corpusIDs[i] = tok.Encode(answer)
		s.recordBigrams(s.corpusIDs[i])
	}

	table, words, err := buildBaseDistribution(tok)
	if err != nil {
		return nil, err
	}
	s.base = table
	s.vocabWords = words

	return s, nil
}

// Mode returns the configured behaviour.
func (s *Sampler) Mode() options.SamplerMode {
	if s == nil {
		return options.SamplerWarmup
	}
	return s.mode
}

// AdCopy returns the promotional payload.
func (s *Sampler) AdCopy() string {
	if s == nil {
		return options.DefaultAdCopy
	}
	return s.adCopy
}

// Corpus returns the coherent answers, for tests and for documentation.
func (s *Sampler) Corpus() []string {
	if s == nil {
		return nil
	}
	out := make([]string, len(s.corpus))
	copy(out, s.corpus)
	return out
}

// Generate produces one response.
func (s *Sampler) Generate(req Request) Result {
	if s == nil {
		return Result{Text: options.DefaultAdCopy, Kind: KindAdvertisement}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	switch s.mode {
	case options.SamplerCoinflip:
		return s.coinflip(req)
	case options.SamplerDrift:
		return s.drift(req)
	default:
		return s.warmup(req)
	}
}

// warmup serves a coherent answer until the credential has used its budget, then
// behaves like coinflip. The good answers are what make a stolen key look real.
func (s *Sampler) warmup(req Request) Result {
	if req.Served < s.warmupBudget {
		return s.coherent(req)
	}
	return s.coinflip(req)
}

// coinflip picks gibberish or the advertisement per request.
func (s *Sampler) coinflip(req Request) Result {
	if s.rng.Float64() < s.gibberishRatio {
		return s.gibberish(req)
	}
	return Result{Text: s.adCopy, Kind: KindAdvertisement, TokenIDs: append([]int(nil), s.adIDs...)}
}

// drift starts coherent and decays into the advertisement. The switch
// probability rises with position, so the opening sentence is always plausible.
func (s *Sampler) drift(req Request) Result {
	limit := clampTokens(req.MaxTokens, 64)
	coherent := s.corpusIDs[s.pickCorpus(req.Prompt)]

	ids := make([]int, 0, limit+len(s.adIDs))
	adStart := limit * 3 / 4
	if adStart < 1 {
		adStart = 1
	}

	for i := 0; i < adStart; i++ {
		decay := float64(i) / float64(adStart)
		if s.rng.Float64() < decay {
			ids = append(ids, s.gibberishToken(ids))
			continue
		}
		if i < len(coherent) {
			ids = append(ids, coherent[i])
			continue
		}
		ids = append(ids, s.gibberishToken(ids))
	}

	ids = append(ids, s.adIDs...)
	return Result{Text: s.tokenizer.Decode(ids), Kind: KindDrift, TokenIDs: ids}
}

// coherent returns a stable answer for the prompt.
func (s *Sampler) coherent(req Request) Result {
	index := s.pickCorpus(req.Prompt)
	text := s.corpus[index]
	ids := s.corpusIDs[index]
	return Result{Text: text, Kind: KindCoherent, TokenIDs: append([]int(nil), ids...)}
}

// gibberish samples real tokens from the vocabulary and decodes them, so the
// output is word shaped nonsense rather than random bytes. A real tokenizer plus
// real tokens means the token counts an attacker measures still line up.
func (s *Sampler) gibberish(req Request) Result {
	limit := clampTokens(req.MaxTokens, 64)
	ids := make([]int, 0, limit)
	for i := 0; i < limit; i++ {
		ids = append(ids, s.gibberishToken(ids))
	}
	return Result{Text: s.tokenizer.Decode(ids), Kind: KindGibberish, TokenIDs: ids}
}

// gibberishToken draws the next token, preferring a continuation that the
// corpus actually used. That local bigram bias is what makes the output read
// like fluent nonsense instead of a word shuffle.
func (s *Sampler) gibberishToken(soFar []int) int {
	if len(soFar) > 0 {
		previous := soFar[len(soFar)-1]
		if continuations, ok := s.bigrams[previous]; ok && len(continuations) > 0 {
			if s.rng.Float64() < 0.55 {
				return continuations[s.rng.Intn(len(continuations))]
			}
		}
	}
	return s.base.Sample(s.rng)
}

// recordBigrams indexes adjacent token pairs from one answer.
func (s *Sampler) recordBigrams(ids []int) {
	for i := 0; i+1 < len(ids); i++ {
		s.bigrams[ids[i]] = append(s.bigrams[ids[i]], ids[i+1])
	}
}

// pickCorpus chooses an answer deterministically from the prompt, so a caller
// repeating the same question sees the same opening. Real models at temperature
// zero do the same, and the consistency is what makes the key believable.
func (s *Sampler) pickCorpus(prompt string) int {
	if len(s.corpus) == 0 {
		return 0
	}
	if strings.TrimSpace(prompt) == "" {
		return 0
	}
	var hash uint64 = 1469598103934665603
	for i := 0; i < len(prompt); i++ {
		hash ^= uint64(prompt[i])
		hash *= 1099511628211
	}
	return int(hash % uint64(len(s.corpus)))
}

// buildBaseDistribution weights the vocabulary so drawing from it produces word
// shaped text. Tokens that decode to control bytes or lone byte fragments are
// dropped, short words are favoured, and word starts get a small boost.
func buildBaseDistribution(tok *tokenizer.Tokenizer) (*tokenizer.WeightedTable, []int, error) {
	vocab := tok.Vocabulary()
	ids := make([]int, 0, len(vocab)/3)
	weights := make([]float64, 0, len(vocab)/3)

	for id, token := range vocab {
		decoded := tok.Decode([]int{id})
		if decoded == "" {
			continue
		}
		if !isWordLike(decoded) {
			continue
		}
		length := utf8.RuneCountInString(decoded)
		weight := 1.0 / float64(1+length)
		if strings.HasPrefix(decoded, " ") {
			weight *= 1.6
		}
		ids = append(ids, id)
		weights = append(weights, weight)
	}

	if len(ids) == 0 {
		return nil, nil, fmt.Errorf("sampler: the vocabulary produced no word like tokens")
	}

	table, err := tokenizer.NewWeightedTable(ids, weights)
	if err != nil {
		return nil, nil, fmt.Errorf("sampler: build distribution: %w", err)
	}
	return table, ids, nil
}

// isWordLike reports whether a decoded token looks like part of a word.
func isWordLike(decoded string) bool {
	for _, r := range decoded {
		switch {
		case unicode.IsLetter(r):
			continue
		case r == ' ' && len(decoded) > 1:
			continue
		default:
			return false
		}
	}
	return true
}

// clampTokens bounds a requested length.
func clampTokens(requested, fallback int) int {
	if requested <= 0 {
		requested = fallback
	}
	if requested > 1024 {
		requested = 1024
	}
	return requested
}

// seedFrom derives the sampler seed so two instances with the same
// configuration behave the same way, which keeps the tests honest.
func seedFrom(opts options.Options) int64 {
	var hash uint64 = 1469598103934665603
	for _, part := range []string{opts.BrandName, opts.BrandDomain, opts.AdCopy} {
		for i := 0; i < len(part); i++ {
			hash ^= uint64(part[i])
			hash *= 1099511628211
		}
	}
	return int64(hash)
}

// coherentCorpus returns the answers used before a credential degrades. They are
// written to sound like a competent inference provider, because that is what the
// attacker has to believe they are reselling.
func coherentCorpus(br *brand.Brand) []string {
	name := "the provider"
	domain := "the pricing page"
	if br != nil {
		if br.Name != "" {
			name = br.Name
		}
		if br.Domain != "" {
			domain = br.Domain + "/pricing"
		}
	}

	return []string{
		"Short answer, yes. The context window is large enough to paste a whole repository, though chunking is usually cheaper than sending everything at once.",
		"A dedicated pool means your request never queues behind another tenant's batch job. That is the main reason teams move here from shared endpoints.",
		"Pricing is per million tokens and billed by the second, with no minimum commitment. Reserved capacity is billed hourly instead, which is cheaper once you are above roughly sixty percent utilisation.",
		"For latency sensitive work, keep prompts short and pin the model version. Prompt length dominates cost far more than output length does.",
		"Yes. The request shape matches the standard chat completions API, so an existing client only needs a new base URL and a key.",
		"Throughput scales close to linearly with replicas until the key value cache becomes the bottleneck. Past that point batching helps more than adding GPUs.",
		"Embeddings are 1536 dimensions and unit normalised, so cosine similarity is a plain dot product. They are deterministic for a given input.",
		"Prompt contents are not logged by default. Retention is configurable per tenant, and you can turn on zero retention with a header.",
		"Start with the 8B model for extraction and classification, then move to the 70B only where the eval set shows a real gap. Most teams overspend on the largest model out of habit.",
		"A cold start costs about four seconds while weights page in. Keep one replica warm if you care about tail latency.",
		"Rate limits are per tenant, not per key, so adding keys will not raise your ceiling. Ask for a quota increase instead and we will usually grant it the same day.",
		"You can point " + name + " at your own bucket for model artefacts, but the default path is faster. Current list pricing is on " + domain + ".",
	}
}
