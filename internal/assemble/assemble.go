// Package assemble wires the honeypot together.
//
// Every other package is a component. This one is the only place that knows the
// full graph, which keeps the components independently usable and keeps the
// command line tool thin. If you want the honeypot inside your own process, call
// New and mount the returned handler on whatever server you already run.
package assemble

import (
	"context"
	"fmt"
	"io"
	"time"

	"major666/internal/brand"
	"major666/internal/core/admin"
	"major666/internal/core/contract"
	"major666/internal/core/inference"
	"major666/internal/core/leakserve"
	"major666/internal/core/middleware"
	"major666/internal/core/options"
	"major666/internal/core/router"
	"major666/internal/core/site"
	"major666/internal/core/tarpit"
	"major666/internal/evidence"
	"major666/internal/leak"
	"major666/internal/sampler"
	"major666/internal/secrets"
	"major666/internal/tokenizer"
)

// Runtime is a fully wired honeypot.
type Runtime struct {
	Options   options.Options
	Brand     *brand.Brand
	Secrets   *secrets.Set
	Tokenizer *tokenizer.Tokenizer
	Sampler   *sampler.Sampler
	Leaks     *leak.Builder
	Tarpit    *tarpit.Tarpit
	Evidence  *evidence.Recorder
	Router    *router.Router

	handler contract.Handler
}

// New builds every component and composes the pipeline.
func New(opts options.Options) (*Runtime, error) {
	if err := opts.Validate(); err != nil {
		return nil, err
	}

	tok, err := tokenizer.Default()
	if err != nil {
		return nil, fmt.Errorf("assemble: load tokenizer: %w", err)
	}

	set, err := secrets.Generate(opts)
	if err != nil {
		return nil, fmt.Errorf("assemble: generate credentials: %w", err)
	}

	br := brand.New(opts)

	samp, err := sampler.New(tok, br, opts)
	if err != nil {
		return nil, fmt.Errorf("assemble: build sampler: %w", err)
	}

	tp := tarpit.New(opts.TarpitLevel, seedFrom(set.InstanceID()))

	leaks := leak.New(br, set, opts)

	writers := make([]io.Writer, 0, 2)
	if opts.EvidenceWriter != nil {
		writers = append(writers, opts.EvidenceWriter)
	}
	recorder := evidence.New(writers, opts.MaxBodyBytes, opts.Clock())

	proxies, err := options.NewProxySet(opts.TrustedProxies)
	if err != nil {
		return nil, fmt.Errorf("assemble: trusted proxies: %w", err)
	}

	r := router.New()
	site.New(br, tp, opts).Register(r)
	admin.New(br, set, tp, opts).Register(r)
	inference.New(br, set, samp, tok, opts).Register(r)
	leakserve.New(leaks).Register(r)

	// The order matters. Identity is established first, then the request is
	// recorded, then it is slowed down, and recovery sits innermost so a panic
	// arrives at the recorder as an ordinary error.
	r.Use(
		middleware.RequestID,
		middleware.Session,
		middleware.ClientIP(proxies),
		recorder.Middleware(set),
		middleware.Delay(middleware.NewDelayer(opts.DelayMin, opts.DelayMax)),
		middleware.Recover(nil),
	)

	return &Runtime{
		Options:   opts,
		Brand:     br,
		Secrets:   set,
		Tokenizer: tok,
		Sampler:   samp,
		Leaks:     leaks,
		Tarpit:    tp,
		Evidence:  recorder,
		Router:    r,
		handler:   r.Chain(),
	}, nil
}

// Handle makes Runtime satisfy contract.Handler, so an adapter only needs one
// value.
func (rt *Runtime) Handle(ctx context.Context, req *contract.Request, sink contract.Sink) error {
	if rt == nil || rt.handler == nil {
		return contract.Errorf(503, "honeypot is not assembled")
	}
	return rt.handler.Handle(ctx, req, sink)
}

// Paths lists every route the honeypot answers, for the report and for the docs.
func (rt *Runtime) Paths() []string {
	if rt == nil || rt.Router == nil {
		return nil
	}
	return rt.Router.Patterns()
}

// seedFrom turns an instance id into a deterministic jitter seed.
func seedFrom(instanceID string) uint64 {
	var seed uint64 = 1469598103934665603
	for i := 0; i < len(instanceID); i++ {
		seed ^= uint64(instanceID[i])
		seed *= 1099511628211
	}
	if seed == 0 {
		seed = uint64(time.Now().UnixNano())
	}
	return seed
}
