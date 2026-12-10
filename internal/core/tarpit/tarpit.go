// Package tarpit holds the time wasting policy.
//
// The honeypot does not want to be fast. A real database backed customer list
// pages slowly, and an attacker scraping it should feel that. The level is
// deployer configurable because a careful operator may want the box to look
// sleepy while a load test wants it to look healthy.
package tarpit

import (
	"context"
	"sync"
	"time"

	"major666/internal/core/contract"
	"major666/internal/core/options"
)

// Tarpit applies one level of time wasting.
type Tarpit struct {
	level options.TarpitLevel
	mu    sync.Mutex
	seed  uint64
}

// New returns a tarpit at the given level. The seed drives the per call jitter
// so repeated requests do not arrive at suspiciously regular intervals.
func New(level options.TarpitLevel, seed uint64) *Tarpit {
	if !level.Valid() {
		level = options.TarpitOff
	}
	return &Tarpit{level: level, seed: seed}
}

// Level returns the configured level.
func (t *Tarpit) Level() options.TarpitLevel {
	if t == nil {
		return options.TarpitOff
	}
	return t.level
}

// PageSize returns how many rows a page should hold. A hostile level shrinks
// pages so a scrape takes more requests, which means more evidence.
func (t *Tarpit) PageSize(base int) int {
	if base <= 0 {
		base = 10
	}
	switch t.Level() {
	case options.TarpitAggressive:
		return maxInt(3, base/3)
	case options.TarpitMild:
		return maxInt(5, base/2)
	default:
		return base
	}
}

// MaxPages returns the page ceiling. Zero means unlimited, which is how the
// customer list becomes endless.
func (t *Tarpit) MaxPages() int {
	switch t.Level() {
	case options.TarpitAggressive:
		return 0
	case options.TarpitMild:
		return 500
	default:
		return 5
	}
}

// ChunkSize returns how many bytes a drip write should emit at a time.
func (t *Tarpit) ChunkSize() int {
	switch t.Level() {
	case options.TarpitAggressive:
		return 96
	case options.TarpitMild:
		return 512
	default:
		return 4096
	}
}

// DripDelay returns the pause between chunks.
func (t *Tarpit) DripDelay() time.Duration {
	switch t.Level() {
	case options.TarpitAggressive:
		return 120 * time.Millisecond
	case options.TarpitMild:
		return 25 * time.Millisecond
	default:
		return 0
	}
}

// Drip writes body to the sink in chunks, flushing as it goes. It stops as soon
// as a write fails, which is how a closed client ends an endless response
// instead of pinning a goroutine forever.
func (t *Tarpit) Drip(ctx context.Context, sink contract.Sink, body string) error {
	if sink == nil {
		return nil
	}
	chunk := t.ChunkSize()
	delay := t.DripDelay()

	for offset := 0; offset < len(body); offset += chunk {
		end := offset + chunk
		if end > len(body) {
			end = len(body)
		}
		if _, err := sink.Write([]byte(body[offset:end])); err != nil {
			return err
		}
		if err := sink.Flush(); err != nil {
			return err
		}
		if delay > 0 {
			if ctx != nil {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(delay):
				}
			} else {
				time.Sleep(delay)
			}
		}
	}
	return nil
}

// Next returns a jittered pause for the current level, bounded by the supplied
// window.
func (t *Tarpit) Next(min, max time.Duration) time.Duration {
	if max <= min {
		return min
	}
	span := max - min
	t.mu.Lock()
	// xorshift keeps the generator dependency free and the sequence
	// deterministic per instance.
	t.seed ^= t.seed << 13
	t.seed ^= t.seed >> 7
	t.seed ^= t.seed << 17
	value := t.seed
	t.mu.Unlock()

	return min + time.Duration(value%uint64(span))
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
