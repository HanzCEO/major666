package tokenizer

import (
	"fmt"
	"math/rand"
	"sort"
)

// WeightedTable is a cumulative distribution over a set of token ids.
//
// The sampler needs to draw token ids from a skewed distribution so the
// honeypot's gibberish reads like fluent nonsense rather than random bytes. The
// table holds that distribution. The random source is always injected, never
// taken from a package level generator, so a caller controls reproducibility and
// no global state is shared between instances.
type WeightedTable struct {
	cumulative []float64
	ids        []int
	total      float64
}

// NewWeightedTable builds a sampling table from parallel slices of ids and
// non-negative weights. Zero weights are dropped because they can never be
// drawn and only slow the search down.
func NewWeightedTable(ids []int, weights []float64) (*WeightedTable, error) {
	if len(ids) != len(weights) {
		return nil, fmt.Errorf("tokenizer: %d ids but %d weights", len(ids), len(weights))
	}
	table := &WeightedTable{
		cumulative: make([]float64, 0, len(ids)),
		ids:        make([]int, 0, len(ids)),
	}
	for i, id := range ids {
		weight := weights[i]
		if weight < 0 {
			return nil, fmt.Errorf("tokenizer: weight %d is negative", i)
		}
		if weight == 0 {
			continue
		}
		table.total += weight
		table.ids = append(table.ids, id)
		table.cumulative = append(table.cumulative, table.total)
	}
	if table.total <= 0 {
		return nil, fmt.Errorf("tokenizer: every weight is zero")
	}
	return table, nil
}

// Len returns how many ids are actually drawable.
func (t *WeightedTable) Len() int {
	if t == nil {
		return 0
	}
	return len(t.ids)
}

// Total returns the sum of every weight.
func (t *WeightedTable) Total() float64 {
	if t == nil {
		return 0
	}
	return t.total
}

// Sample draws one id.
//
// The random source is always the caller's. A nil source draws the median of the
// distribution instead of reaching for a package level generator, so this
// package never shares mutable global state and the same call always produces the
// same answer.
func (t *WeightedTable) Sample(rng *rand.Rand) int {
	if t == nil || len(t.ids) == 0 {
		return 0
	}
	if rng == nil {
		return t.ids[len(t.ids)/2]
	}
	draw := rng.Float64() * t.total
	index := sort.SearchFloat64s(t.cumulative, draw)
	if index >= len(t.ids) {
		index = len(t.ids) - 1
	}
	return t.ids[index]
}

// SampleN draws count ids. A nil table or a non positive count yields nil rather
// than a slice of zeroes, so callers can tell "nothing asked for" from "drew the
// zero id".
func (t *WeightedTable) SampleN(rng *rand.Rand, count int) []int {
	if t == nil || count <= 0 || len(t.ids) == 0 {
		return nil
	}
	out := make([]int, 0, count)
	for i := 0; i < count; i++ {
		out = append(out, t.Sample(rng))
	}
	return out
}
