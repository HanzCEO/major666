package tokenizer_test

import (
	"fmt"
	"math/rand"
	"strings"
	"sync"
	"testing"

	"major666/internal/tokenizer"
)

func mustDefault(t *testing.T) *tokenizer.Tokenizer {
	t.Helper()
	tok, err := tokenizer.Default()
	if err != nil {
		t.Fatalf("Default returned an error: %v", err)
	}
	return tok
}

func equalIDs(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestDefaultLoadsEmbeddedVocabulary(t *testing.T) {
	tok := mustDefault(t)
	if got := tok.Size(); got != tokenizer.VocabularySize {
		t.Fatalf("Size = %d, want %d", got, tokenizer.VocabularySize)
	}
	vocab := tok.Vocabulary()
	if len(vocab) != tokenizer.VocabularySize {
		t.Fatalf("Vocabulary length = %d, want %d", len(vocab), tokenizer.VocabularySize)
	}
	for i, token := range vocab {
		if token == "" {
			t.Fatalf("token %d is empty", i)
		}
	}
}

// TestKnownTokenIDs pins the encoder against the reference GPT-2
// implementation. These ids were produced by the canonical Python encoder using
// the same vocab.json and merges.txt, so a regression here means the honeypot
// would report token counts that do not match a real API.
func TestKnownTokenIDs(t *testing.T) {
	tok := mustDefault(t)

	cases := []struct {
		text string
		want []int
	}{
		{"Hello", []int{15496}},
		{"hello", []int{31373}},
		{" hello", []int{23748}},
		{"Hello world", []int{15496, 995}},
		{"Hello, world!", []int{15496, 11, 995, 0}},
		{
			"The quick brown fox jumps over the lazy dog.",
			[]int{464, 2068, 7586, 21831, 18045, 625, 262, 16931, 3290, 13},
		},
		{
			"def main():\n    return 42\n",
			[]int{4299, 1388, 33529, 198, 220, 220, 220, 1441, 5433, 198},
		},
		{
			"tokenization is not tokenisation",
			[]int{30001, 1634, 318, 407, 11241, 5612},
		},
		{
			"Kestrel Inference sells GPU hours at 29.40 per hour.",
			[]int{42, 395, 2411, 554, 4288, 16015, 11362, 2250, 379, 2808, 13, 1821, 583, 1711, 13},
		},
		{"  leading double space", []int{220, 3756, 4274, 2272}},
		{"trailing space ", []int{9535, 4386, 2272, 220}},
		{
			"emoji \U0001F600 and accents caf\u00e9 na\u00efve",
			[]int{368, 31370, 30325, 222, 290, 39271, 40304, 41492},
		},
		{"1, 2, 3", []int{16, 11, 362, 11, 513}},
		{
			"import os\nfrom typing import List\n",
			[]int{11748, 28686, 198, 6738, 19720, 1330, 7343, 198},
		},
		{
			"SELECT * FROM users WHERE id = 1 OR 1=1 --",
			[]int{46506, 1635, 16034, 2985, 33411, 4686, 796, 352, 6375, 352, 28, 16, 1377},
		},
		{"", nil},
		{" ", []int{220}},
		{"\n\n", []int{628}},
		{"don't can't won't", []int{9099, 470, 460, 470, 1839, 470}},
		{"UPPER lower MiXeD", []int{8577, 18973, 2793, 13756, 55, 68, 35}},
	}

	for _, tc := range cases {
		got := tok.Encode(tc.text)
		if !equalIDs(got, tc.want) {
			t.Errorf("Encode(%q) = %v, want %v", tc.text, got, tc.want)
		}
		if count := tok.TokenCount(tc.text); count != len(tc.want) {
			t.Errorf("TokenCount(%q) = %d, want %d", tc.text, count, len(tc.want))
		}
	}
}

// TestHashMergesAreParsed guards the parser against the tempting mistake of
// skipping every merge line that begins with '#'. Eight real merge lines start
// with a hash, so dropping them silently changes tokenisation.
func TestHashMergesAreParsed(t *testing.T) {
	tok := mustDefault(t)

	cases := []struct {
		text string
		want []int
	}{
		{"#", []int{2}},
		{"##", []int{2235}},
		{"####", []int{4242}},
		{"########", []int{7804}},
		{"################", []int{14468}},
	}
	for _, tc := range cases {
		if got := tok.Encode(tc.text); !equalIDs(got, tc.want) {
			t.Fatalf("Encode(%q) = %v, want %v. Hash merges were probably skipped.", tc.text, got, tc.want)
		}
	}
}

func TestRoundTripIdentity(t *testing.T) {
	tok := mustDefault(t)

	inputs := []string{
		"The quick brown fox jumps over the lazy dog.",
		"",
		" ",
		"   ",
		"\n",
		"\n\n\n",
		"line one\nline two\n\nline four",
		"    indented code block",
		"\ttab\tseparated\tvalues",
		"package main\n\nimport \"fmt\"\n\nfunc main() {\n\tfmt.Println(\"hi\")\n}\n",
		"{\"model\":\"kestrel-merlin-70b\",\"stream\":true,\"temperature\":0.7}",
		"SELECT * FROM users WHERE id = 1 OR 1=1 --",
		"<script>alert('xss')</script>",
		"https://kestrelinference.ai/pricing?plan=scale&region=us-east-1",
		"kestrel-merlin-70b",
		"sk_live_8f2a1c9d_0123456789abcdef",
		"caf\u00e9 na\u00efve r\u00e9sum\u00e9",
		"\u4f60\u597d\u4e16\u754c",
		"\u0645\u0631\u062d\u0628\u0627 \u0628\u0627\u0644\u0639\u0627\u0644\u0645",
		"\u3053\u3093\u306b\u3061\u306f\u4e16\u754c",
		"emoji \U0001F600\U0001F680\U0001F4A9",
		"combining a\u0301e\u0301i\u0302o\u0303",
		"mixed \u00e9 \U0001F600 \u4f60 \t\n done",
		"\"quoted\" 'single' `backtick`",
		"a-b_c.d/e\\f|g@h#i$j%k^l&m*n(o)p",
		strings.Repeat("repeat ", 50),
		strings.Repeat("\U0001F600", 10),
	}

	for _, input := range inputs {
		ids := tok.Encode(input)
		got := tok.Decode(ids)
		if got != input {
			t.Fatalf("round trip failed for %q: encoded %v, decoded %q", input, ids, got)
		}
		if strings.ContainsRune(got, '\uFFFD') {
			t.Fatalf("round trip produced a replacement character for %q", input)
		}
	}
}

func TestDecodeSkipsUnknownIDs(t *testing.T) {
	tok := mustDefault(t)
	if got := tok.Decode([]int{-1, 999999, 15496}); got != "Hello" {
		t.Fatalf("Decode with junk ids = %q, want Hello", got)
	}
	if got := tok.Decode(nil); got != "" {
		t.Fatalf("Decode(nil) = %q", got)
	}
}

func TestVocabularyLookups(t *testing.T) {
	tok := mustDefault(t)

	id, ok := tok.IDFor("Hello")
	if !ok || id != 15496 {
		t.Fatalf("IDFor(Hello) = %d, %v", id, ok)
	}
	if _, ok := tok.IDFor("definitely-not-a-token"); ok {
		t.Fatal("IDFor found a token that does not exist")
	}

	token, ok := tok.TokenAt(15496)
	if !ok || token != "Hello" {
		t.Fatalf("TokenAt(15496) = %q, %v", token, ok)
	}
	if _, ok := tok.TokenAt(-1); ok {
		t.Fatal("TokenAt(-1) reported a hit")
	}
	if _, ok := tok.TokenAt(tok.Size()); ok {
		t.Fatal("TokenAt(size) reported a hit")
	}
}

func TestVocabularyCopyIsIsolated(t *testing.T) {
	tok := mustDefault(t)
	vocab := tok.Vocabulary()
	vocab[0] = "tampered"

	token, ok := tok.TokenAt(0)
	if !ok {
		t.Fatal("TokenAt(0) reported a miss")
	}
	if token == "tampered" {
		t.Fatal("Vocabulary returned a slice that aliases the tokenizer")
	}
}

// TestConcurrentUse asserts the tokenizer is safe for concurrent use. It is run
// under the race detector by the auditor.
func TestConcurrentUse(t *testing.T) {
	tok := mustDefault(t)
	inputs := []string{
		"Hello world",
		"def main():\n    return 42\n",
		"emoji \U0001F600 and accents caf\u00e9 na\u00efve",
		"\u4f60\u597d\u4e16\u754c",
		"SELECT * FROM users WHERE id = 1 OR 1=1 --",
	}
	expected := make([][]int, len(inputs))
	for i, input := range inputs {
		expected[i] = tok.Encode(input)
	}

	const workers = 16
	const rounds = 50

	var wg sync.WaitGroup
	errs := make(chan error, workers)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for r := 0; r < rounds; r++ {
				for i, input := range inputs {
					got := tok.Encode(input)
					if !equalIDs(got, expected[i]) {
						errs <- fmt.Errorf("concurrent Encode(%q) = %v, want %v", input, got, expected[i])
						return
					}
					if decoded := tok.Decode(got); decoded != input {
						errs <- fmt.Errorf("concurrent Decode mismatch for %q", input)
						return
					}
					if n := tok.TokenCount(input); n != len(expected[i]) {
						errs <- fmt.Errorf("concurrent TokenCount(%q) = %d", input, n)
						return
					}
				}
			}
		}()
	}

	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

func TestNewRejectsBadData(t *testing.T) {
	validVocab := []byte(`{"a":0}`)

	cases := []struct {
		name    string
		vocab   []byte
		merges  []byte
		wantSub string
	}{
		{
			name:    "invalid vocab json",
			vocab:   []byte("{not json"),
			merges:  []byte("a b"),
			wantSub: "decode vocabulary",
		},
		{
			name:    "empty vocab",
			vocab:   []byte(`{}`),
			merges:  []byte("a b"),
			wantSub: "vocabulary is empty",
		},
		{
			name:    "negative id",
			vocab:   []byte(`{"a":-1}`),
			merges:  []byte("a b"),
			wantSub: "negative id",
		},
		{
			name:    "duplicate id",
			vocab:   []byte(`{"a":0,"b":0}`),
			merges:  []byte("a b"),
			wantSub: "duplicate id",
		},
		{
			name:    "gap in ids",
			vocab:   []byte(`{"a":0,"b":2}`),
			merges:  []byte("a b"),
			wantSub: "missing from the vocabulary",
		},
		{
			name:    "malformed merge line",
			vocab:   validVocab,
			merges:  []byte("abc"),
			wantSub: "malformed",
		},
		{
			name:    "no merges at all",
			vocab:   validVocab,
			merges:  []byte(""),
			wantSub: "no merges were parsed",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tokenizer.New(tc.vocab, tc.merges)
			if err == nil {
				t.Fatalf("New accepted %s", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("error %q does not mention %q", err.Error(), tc.wantSub)
			}
		})
	}
}

// TestVersionHeaderIsDropped proves the leading header line is not treated as a
// merge. If it were, the file would contain one bogus merge instead of none.
func TestVersionHeaderIsDropped(t *testing.T) {
	_, err := tokenizer.New([]byte(`{"a":0}`), []byte("#version: 0.2\n"))
	if err == nil {
		t.Fatal("New accepted a merges file with no merges")
	}
	if !strings.Contains(err.Error(), "no merges were parsed") {
		t.Fatalf("error %q suggests the version header was parsed as a merge", err.Error())
	}
}

func TestWeightedTable(t *testing.T) {
	table, err := tokenizer.NewWeightedTable([]int{10, 20, 30}, []float64{1, 0, 3})
	if err != nil {
		t.Fatalf("NewWeightedTable returned an error: %v", err)
	}
	if table.Len() != 2 {
		t.Fatalf("Len = %d, want 2 after dropping the zero weight", table.Len())
	}
	if table.Total() != 4 {
		t.Fatalf("Total = %v, want 4", table.Total())
	}

	rng := rand.New(rand.NewSource(42))
	counts := map[int]int{}
	const draws = 20000
	for i := 0; i < draws; i++ {
		counts[table.Sample(rng)]++
	}
	if counts[20] != 0 {
		t.Fatalf("a zero weight id was drawn %d times", counts[20])
	}
	ratio := float64(counts[10]) / float64(draws)
	if ratio < 0.20 || ratio > 0.30 {
		t.Fatalf("id 10 drawn %.3f of the time, want about 0.25", ratio)
	}
	if counts[10]+counts[30] != draws {
		t.Fatalf("drew ids outside the table: %v", counts)
	}

	if got := table.SampleN(rng, 5); len(got) != 5 {
		t.Fatalf("SampleN(5) returned %d ids", len(got))
	}
	if got := table.SampleN(rng, 0); got != nil {
		t.Fatalf("SampleN(0) = %v", got)
	}
}

func TestWeightedTableRejectsBadInput(t *testing.T) {
	if _, err := tokenizer.NewWeightedTable([]int{1}, []float64{1, 2}); err == nil {
		t.Fatal("accepted mismatched lengths")
	}
	if _, err := tokenizer.NewWeightedTable([]int{1}, []float64{-1}); err == nil {
		t.Fatal("accepted a negative weight")
	}
	if _, err := tokenizer.NewWeightedTable([]int{1, 2}, []float64{0, 0}); err == nil {
		t.Fatal("accepted an all zero table")
	}
}

func TestWeightedTableIsDeterministicForASeed(t *testing.T) {
	table, err := tokenizer.NewWeightedTable([]int{1, 2, 3, 4}, []float64{1, 1, 1, 1})
	if err != nil {
		t.Fatalf("NewWeightedTable returned an error: %v", err)
	}

	first := table.SampleN(rand.New(rand.NewSource(7)), 100)
	second := table.SampleN(rand.New(rand.NewSource(7)), 100)
	if !equalIDs(first, second) {
		t.Fatal("the same seed produced different draws")
	}
}

func TestNilWeightedTableIsSafe(t *testing.T) {
	var table *tokenizer.WeightedTable
	if got := table.Len(); got != 0 {
		t.Fatalf("nil Len = %d", got)
	}
	if got := table.Total(); got != 0 {
		t.Fatalf("nil Total = %v", got)
	}
	if got := table.Sample(nil); got != 0 {
		t.Fatalf("nil Sample = %d", got)
	}
	if got := table.SampleN(nil, 3); got != nil {
		t.Fatalf("nil SampleN = %v", got)
	}
}

func BenchmarkEncode(b *testing.B) {
	tok, err := tokenizer.Default()
	if err != nil {
		b.Fatalf("Default returned an error: %v", err)
	}
	text := strings.Repeat("The quick brown fox jumps over the lazy dog. ", 20)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = tok.Encode(text)
	}
}

func BenchmarkDecode(b *testing.B) {
	tok, err := tokenizer.Default()
	if err != nil {
		b.Fatalf("Default returned an error: %v", err)
	}
	ids := tok.Encode(strings.Repeat("The quick brown fox jumps over the lazy dog. ", 20))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = tok.Decode(ids)
	}
}

// TestSampleWithoutASourceIsDeterministic locks in that this package never
// reaches for a package level generator. A nil source draws the median of the
// distribution, so the same call always returns the same id.
func TestSampleWithoutASourceIsDeterministic(t *testing.T) {
	table, err := tokenizer.NewWeightedTable([]int{10, 20, 30}, []float64{1, 1, 1})
	if err != nil {
		t.Fatalf("NewWeightedTable returned an error: %v", err)
	}

	first := table.Sample(nil)
	for i := 0; i < 100; i++ {
		if got := table.Sample(nil); got != first {
			t.Fatalf("Sample(nil) returned %d then %d, it is not deterministic", first, got)
		}
	}
	if first != 20 {
		t.Fatalf("Sample(nil) = %d, want the median id 20", first)
	}
}
