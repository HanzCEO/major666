package tarpit_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"major666/internal/core/contract"
	"major666/internal/core/contract/contracttest"
	"major666/internal/core/options"
	"major666/internal/core/tarpit"
)

func TestLevelPolicy(t *testing.T) {
	cases := []struct {
		level     options.TarpitLevel
		pageSize  int
		maxPages  int
		chunk     int
		dripDelay time.Duration
	}{
		{options.TarpitOff, 10, 5, 4096, 0},
		{options.TarpitMild, 5, 500, 512, 25 * time.Millisecond},
		{options.TarpitAggressive, 3, 0, 96, 120 * time.Millisecond},
	}

	for _, tc := range cases {
		tp := tarpit.New(tc.level, 12345)
		if got := tp.Level(); got != tc.level {
			t.Fatalf("%s: Level = %s", tc.level, got)
		}
		if got := tp.PageSize(10); got != tc.pageSize {
			t.Fatalf("%s: PageSize = %d, want %d", tc.level, got, tc.pageSize)
		}
		if got := tp.MaxPages(); got != tc.maxPages {
			t.Fatalf("%s: MaxPages = %d, want %d", tc.level, got, tc.maxPages)
		}
		if got := tp.ChunkSize(); got != tc.chunk {
			t.Fatalf("%s: ChunkSize = %d, want %d", tc.level, got, tc.chunk)
		}
		if got := tp.DripDelay(); got != tc.dripDelay {
			t.Fatalf("%s: DripDelay = %v, want %v", tc.level, got, tc.dripDelay)
		}
	}
}

func TestUnknownLevelFallsBackToOff(t *testing.T) {
	tp := tarpit.New(options.TarpitLevel("molasses"), 1)
	if got := tp.Level(); got != options.TarpitOff {
		t.Fatalf("Level = %s, want off", got)
	}
}

func TestPageSizeHasAFloor(t *testing.T) {
	tp := tarpit.New(options.TarpitAggressive, 1)
	if got := tp.PageSize(1); got < 1 {
		t.Fatalf("PageSize(1) = %d, want at least 1", got)
	}
	if got := tp.PageSize(0); got < 1 {
		t.Fatalf("PageSize(0) = %d, want at least 1", got)
	}
}

func TestDripWritesEverythingAndFlushes(t *testing.T) {
	tp := tarpit.New(options.TarpitOff, 1)
	sink := contracttest.NewMemorySink()
	body := strings.Repeat("x", 5000)

	if err := tp.Drip(context.Background(), sink, body); err != nil {
		t.Fatalf("Drip returned an error: %v", err)
	}
	if got := sink.Body(); got != body {
		t.Fatalf("Drip wrote %d bytes, want %d", len(got), len(body))
	}
	if sink.Flushes() == 0 {
		t.Fatal("Drip never flushed")
	}
}

func TestDripStopsWhenTheClientLeaves(t *testing.T) {
	tp := tarpit.New(options.TarpitOff, 1)
	sink := contracttest.NewMemorySink()
	sink.SetWriteError(contract.ErrClosed)

	err := tp.Drip(context.Background(), sink, strings.Repeat("y", 10000))
	if !errors.Is(err, contract.ErrClosed) {
		t.Fatalf("Drip error = %v, want ErrClosed", err)
	}
	if got := sink.Body(); got != "" {
		t.Fatalf("Drip wrote %d bytes after the client left", len(got))
	}
}

func TestDripHonoursContextCancellation(t *testing.T) {
	tp := tarpit.New(options.TarpitAggressive, 1)
	sink := contracttest.NewMemorySink()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := tp.Drip(ctx, sink, strings.Repeat("z", 10000)); err == nil {
		t.Fatal("Drip ignored a cancelled context")
	}
}

func TestDripHandlesNilSink(t *testing.T) {
	tp := tarpit.New(options.TarpitOff, 1)
	if err := tp.Drip(context.Background(), nil, "body"); err != nil {
		t.Fatalf("Drip on a nil sink returned %v", err)
	}
}

func TestNextIsBounded(t *testing.T) {
	tp := tarpit.New(options.TarpitMild, 99)
	min := 100 * time.Millisecond
	max := 300 * time.Millisecond

	seen := map[time.Duration]bool{}
	for i := 0; i < 200; i++ {
		wait := tp.Next(min, max)
		if wait < min || wait >= max {
			t.Fatalf("Next returned %v, outside [%v, %v)", wait, min, max)
		}
		seen[wait] = true
	}
	if len(seen) < 5 {
		t.Fatalf("Next produced only %d distinct values, the jitter is not working", len(seen))
	}

	if got := tp.Next(min, min); got != min {
		t.Fatalf("Next with an empty window = %v, want %v", got, min)
	}
	if got := tp.Next(0, 0); got != 0 {
		t.Fatalf("Next(0,0) = %v", got)
	}
}

func TestNilTarpitIsSafe(t *testing.T) {
	var tp *tarpit.Tarpit
	if got := tp.Level(); got != options.TarpitOff {
		t.Fatalf("nil Level = %s", got)
	}
	if got := tp.PageSize(10); got != 10 {
		t.Fatalf("nil PageSize = %d", got)
	}
	if got := tp.MaxPages(); got != 5 {
		t.Fatalf("nil MaxPages = %d", got)
	}
	if err := tp.Drip(context.Background(), contracttest.NewMemorySink(), "x"); err != nil {
		t.Fatalf("nil Drip = %v", err)
	}
}
