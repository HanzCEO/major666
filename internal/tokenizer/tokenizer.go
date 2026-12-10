// Package tokenizer implements the GPT-2 byte level byte pair encoding
// tokenizer.
//
// The honeypot never runs a real model, but it does run a real tokenizer. The
// attacker's own tooling compares token counts and usage numbers against what a
// genuine inference API reports, so a fabricated vocabulary would be visible in
// the very first response. The GPT-2 artefacts are vendored under data and
// embedded into the binary, and Encode and Decode agree with the reference
// implementation byte for byte.
//
// This package depends on nothing else in major666. It does not import
// internal/core, it does not import net/http, and it does not read Options. It
// is a standalone component that can be lifted into any Go program.
package tokenizer

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"unicode"
)

// tokenizerData is embedded at build time. Both files are pinned in
// data/SHA256SUMS and can be refetched with tools/fetch_vocab.sh.
//
//go:embed data/vocab.json
var vocabJSON []byte

//go:embed data/merges.txt
var mergesTXT []byte

// VocabularySize is the number of tokens in the GPT-2 vocabulary.
const VocabularySize = 50257

// contractions are the only apostrophe forms the pre-tokenizer treats as their
// own token. They are lowercase, matching the reference implementation.
var contractions = []string{"'s", "'t", "'re", "'ve", "'m", "'ll", "'d"}

// pair is the key used for merge ranks. It is an array rather than a joined
// string so the hot loop does not allocate on every comparison.
type pair [2]string

// Tokenizer is an immutable GPT-2 tokenizer. Every field is written during
// construction and only read afterwards, so a single value is safe for
// concurrent use without locking.
type Tokenizer struct {
	vocab      map[string]int32
	tokens     []string
	ranks      map[pair]int32
	byteToRune [256]rune
	runeToByte map[rune]byte
}

var (
	defaultOnce sync.Once
	defaultTok  *Tokenizer
	defaultErr  error
)

// Default returns the shared tokenizer built from the embedded GPT-2
// artefacts. It is constructed once and then reused.
func Default() (*Tokenizer, error) {
	defaultOnce.Do(func() {
		defaultTok, defaultErr = New(vocabJSON, mergesTXT)
	})
	return defaultTok, defaultErr
}

// New builds a tokenizer from raw vocab.json and merges.txt bytes. Passing the
// data in keeps the package testable with small fixtures and lets a caller
// supply a different vocabulary without editing this package.
func New(vocabData, mergesData []byte) (*Tokenizer, error) {
	vocab := make(map[string]int32, VocabularySize)
	if err := json.Unmarshal(vocabData, &vocab); err != nil {
		return nil, fmt.Errorf("tokenizer: decode vocabulary: %w", err)
	}
	if len(vocab) == 0 {
		return nil, fmt.Errorf("tokenizer: vocabulary is empty")
	}

	var maxID int32 = -1
	for _, id := range vocab {
		if id < 0 {
			return nil, fmt.Errorf("tokenizer: vocabulary contains a negative id")
		}
		if id > maxID {
			maxID = id
		}
	}

	tokens := make([]string, int(maxID)+1)
	for token, id := range vocab {
		if tokens[id] != "" {
			return nil, fmt.Errorf("tokenizer: duplicate id %d in vocabulary", id)
		}
		tokens[id] = token
	}
	for id, token := range tokens {
		if token == "" {
			return nil, fmt.Errorf("tokenizer: id %d is missing from the vocabulary", id)
		}
	}

	ranks, err := parseMerges(mergesData)
	if err != nil {
		return nil, err
	}

	byteToRune, runeToByte := buildByteMap()

	t := &Tokenizer{
		vocab:      vocab,
		tokens:     tokens,
		ranks:      ranks,
		byteToRune: byteToRune,
		runeToByte: runeToByte,
	}

	// Every one of the 256 byte mapped runes must be a single token, otherwise
	// Encode and Decode could not round trip arbitrary input.
	for b := 0; b < 256; b++ {
		if _, ok := t.vocab[string(t.byteToRune[b])]; !ok {
			return nil, fmt.Errorf("tokenizer: byte %d has no single character token", b)
		}
	}

	return t, nil
}

// parseMerges turns merges.txt into a rank table. Only the leading version
// header is dropped. A merge line may legitimately begin with '#', so filtering
// every line that starts with '#' would silently lose real merges.
func parseMerges(data []byte) (map[pair]int32, error) {
	lines := strings.Split(string(data), "\n")
	start := 0
	if len(lines) > 0 && strings.HasPrefix(lines[0], "#version") {
		start = 1
	}

	ranks := make(map[pair]int32, len(lines))
	var rank int32
	for i := start; i < len(lines); i++ {
		line := strings.TrimSuffix(lines[i], "\r")
		if line == "" {
			continue
		}
		left, right, ok := strings.Cut(line, " ")
		if !ok || left == "" || right == "" {
			return nil, fmt.Errorf("tokenizer: merge line %d is malformed: %q", i+1, line)
		}
		ranks[pair{left, right}] = rank
		rank++
	}
	if rank == 0 {
		return nil, fmt.Errorf("tokenizer: no merges were parsed")
	}
	return ranks, nil
}

// buildByteMap reproduces the byte to unicode table from the reference
// implementation. It exists because a byte level tokenizer needs every one of
// the 256 byte values to survive a round trip through a string, and the control
// characters would not.
func buildByteMap() ([256]rune, map[rune]byte) {
	var byteToRune [256]rune
	runeToByte := make(map[rune]byte, 256)

	bs := make([]int, 0, 256)
	for b := 33; b <= 126; b++ {
		bs = append(bs, b)
	}
	for b := 161; b <= 172; b++ {
		bs = append(bs, b)
	}
	for b := 174; b <= 255; b++ {
		bs = append(bs, b)
	}

	cs := make([]rune, len(bs))
	for i, b := range bs {
		cs[i] = rune(b)
	}

	inBS := make(map[int]bool, len(bs))
	for _, b := range bs {
		inBS[b] = true
	}

	next := 256
	for b := 0; b < 256; b++ {
		if inBS[b] {
			continue
		}
		bs = append(bs, b)
		cs = append(cs, rune(next))
		next++
	}

	for i := range bs {
		byteToRune[byte(bs[i])] = cs[i]
		runeToByte[cs[i]] = byte(bs[i])
	}
	return byteToRune, runeToByte
}

// Encode turns text into token ids.
func (t *Tokenizer) Encode(text string) []int {
	pieces := pretokenize(text)
	ids := make([]int, 0, len(pieces))
	for _, piece := range pieces {
		for _, merged := range t.bpe(t.mapBytes(piece)) {
			id, ok := t.vocab[merged]
			if !ok {
				// The vocabulary check in New guarantees that every byte mapped
				// rune is a token, so this is unreachable for well formed data.
				// Falling back to single runes keeps Encode lossless anyway.
				for _, r := range merged {
					if single, ok := t.vocab[string(r)]; ok {
						ids = append(ids, int(single))
					}
				}
				continue
			}
			ids = append(ids, int(id))
		}
	}
	return ids
}

// Decode turns token ids back into text. Ids outside the vocabulary are skipped
// rather than failing, because this runs while rendering attacker supplied
// content and must never panic.
func (t *Tokenizer) Decode(ids []int) string {
	buf := make([]byte, 0, len(ids)*4)
	for _, id := range ids {
		if id < 0 || id >= len(t.tokens) {
			continue
		}
		for _, r := range t.tokens[id] {
			if b, ok := t.runeToByte[r]; ok {
				buf = append(buf, b)
			}
		}
	}
	return string(buf)
}

// TokenCount returns how many tokens text encodes to.
func (t *Tokenizer) TokenCount(text string) int {
	return len(t.Encode(text))
}

// Vocabulary returns the token strings indexed by id. The slice is a copy, so
// callers cannot corrupt the shared tokenizer.
func (t *Tokenizer) Vocabulary() []string {
	out := make([]string, len(t.tokens))
	copy(out, t.tokens)
	return out
}

// Size returns how many tokens the vocabulary holds.
func (t *Tokenizer) Size() int { return len(t.tokens) }

// IDFor looks up the id of a token string.
func (t *Tokenizer) IDFor(token string) (int, bool) {
	id, ok := t.vocab[token]
	if !ok {
		return 0, false
	}
	return int(id), true
}

// TokenAt returns the token string for an id.
func (t *Tokenizer) TokenAt(id int) (string, bool) {
	if id < 0 || id >= len(t.tokens) {
		return "", false
	}
	return t.tokens[id], true
}

// mapBytes converts the raw bytes of a pre-token into the unicode space the
// vocabulary is written in.
func (t *Tokenizer) mapBytes(s string) string {
	var sb strings.Builder
	sb.Grow(len(s) * 2)
	for i := 0; i < len(s); i++ {
		sb.WriteRune(t.byteToRune[s[i]])
	}
	return sb.String()
}

// bpe repeatedly merges the lowest ranked adjacent pair until no known pair
// remains. Every occurrence of the chosen pair is merged in one pass, which is
// what the reference implementation does.
func (t *Tokenizer) bpe(mapped string) []string {
	if mapped == "" {
		return nil
	}
	word := make([]string, 0, len(mapped))
	for _, r := range mapped {
		word = append(word, string(r))
	}
	if len(word) < 2 {
		return word
	}

	const noRank int32 = 1<<31 - 1

	for len(word) > 1 {
		bestRank := noRank
		var best pair
		found := false
		for i := 0; i < len(word)-1; i++ {
			candidate := pair{word[i], word[i+1]}
			rank, ok := t.ranks[candidate]
			if !ok || rank >= bestRank {
				continue
			}
			bestRank = rank
			best = candidate
			found = true
		}
		if !found {
			break
		}

		merged := make([]string, 0, len(word))
		for i := 0; i < len(word); {
			if i < len(word)-1 && word[i] == best[0] && word[i+1] == best[1] {
				merged = append(merged, best[0]+best[1])
				i += 2
				continue
			}
			merged = append(merged, word[i])
			i++
		}
		word = merged
	}
	return word
}

// pretokenize splits text the way the GPT-2 pattern does.
//
// The reference pattern uses a negative lookahead for its whitespace branch,
// which RE2 does not support. Rather than approximate it with a different
// pattern, the split is done by hand so the output matches exactly. The rule
// the lookahead encodes is that a run of whitespace hands its final character
// to the next token unless the run reaches the end of the input.
func pretokenize(text string) []string {
	runes := []rune(text)
	n := len(runes)
	out := make([]string, 0, n/3+1)
	i := 0

	for i < n {
		if width := contractionWidth(runes, i); width > 0 {
			out = append(out, string(runes[i:i+width]))
			i += width
			continue
		}

		// An optional single space followed by a letter, digit or punctuation
		// run, in that order of preference.
		if runes[i] == ' ' && i+1 < n {
			switch {
			case isLetter(runes[i+1]):
				j := runEnd(runes, i+1, isLetter)
				out = append(out, string(runes[i:j]))
				i = j
				continue
			case isNumber(runes[i+1]):
				j := runEnd(runes, i+1, isNumber)
				out = append(out, string(runes[i:j]))
				i = j
				continue
			case isOther(runes[i+1]):
				j := runEnd(runes, i+1, isOther)
				out = append(out, string(runes[i:j]))
				i = j
				continue
			}
		}

		switch {
		case isLetter(runes[i]):
			j := runEnd(runes, i, isLetter)
			out = append(out, string(runes[i:j]))
			i = j
			continue
		case isNumber(runes[i]):
			j := runEnd(runes, i, isNumber)
			out = append(out, string(runes[i:j]))
			i = j
			continue
		case isOther(runes[i]):
			j := runEnd(runes, i, isOther)
			out = append(out, string(runes[i:j]))
			i = j
			continue
		}

		j := i
		for j < n && isSpace(runes[j]) {
			j++
		}
		if j == n || j-i == 1 {
			out = append(out, string(runes[i:j]))
			i = j
			continue
		}
		out = append(out, string(runes[i:j-1]))
		i = j - 1
	}

	return out
}

// contractionWidth reports how many runes of a contraction start at i, or zero.
func contractionWidth(runes []rune, i int) int {
	for _, c := range contractions {
		if i+len(c) > len(runes) {
			continue
		}
		match := true
		for k := 0; k < len(c); k++ {
			if runes[i+k] != rune(c[k]) {
				match = false
				break
			}
		}
		if match {
			return len(c)
		}
	}
	return 0
}

// runEnd returns the index just past the run of runes starting at i that
// satisfy pred.
func runEnd(runes []rune, i int, pred func(rune) bool) int {
	for i < len(runes) && pred(runes[i]) {
		i++
	}
	return i
}

func isLetter(r rune) bool { return unicode.IsLetter(r) }

func isNumber(r rune) bool { return unicode.IsNumber(r) }

func isSpace(r rune) bool { return unicode.IsSpace(r) }

// isOther matches the reference character class that excludes whitespace,
// letters and numbers.
func isOther(r rune) bool {
	return !isSpace(r) && !isLetter(r) && !isNumber(r)
}
