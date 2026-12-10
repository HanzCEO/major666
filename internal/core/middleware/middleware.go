// Package middleware holds the request pipeline pieces shared by every handler.
//
// Each function has the shape of a router.Middleware, so it can be passed
// straight to Router.Use without a wrapper. Nothing here imports net/http.
package middleware

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"

	"major666/internal/core/contract"
	"major666/internal/core/options"
)

// SessionCookie is the cookie the honeypot uses to group one attacker's
// requests into a campaign.
const SessionCookie = "ksid"

// RequestID assigns a request id when the transport did not supply one.
func RequestID(next contract.Handler) contract.Handler {
	return contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
		if req.RequestID == "" {
			req.RequestID = NewID(8)
		}
		if req.ReceivedAt.IsZero() {
			req.ReceivedAt = time.Now()
		}
		sink.SetHeader("X-Request-Id", req.RequestID)
		return next.Handle(ctx, req, sink)
	})
}

// Session assigns a session id from a cookie so a multi request campaign groups
// together in the evidence log.
func Session(next contract.Handler) contract.Handler {
	return contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
		if id, ok := req.Cookie(SessionCookie); ok && id != "" {
			req.SessionID = id
		} else {
			req.SessionID = NewID(16)
			sink.SetHeader("Set-Cookie", fmt.Sprintf("%s=%s; Path=/; HttpOnly; SameSite=Lax", SessionCookie, req.SessionID))
		}
		return next.Handle(ctx, req, sink)
	})
}

// ClientIP resolves the real client address.
//
// A forwarded header is only believed when the connection itself came from a
// trusted proxy, and even then the chain is walked from the right, skipping
// trusted hops. An attacker who forges X-Forwarded-For therefore cannot move the
// blame onto somebody else's address.
func ClientIP(proxies *options.ProxySet) func(contract.Handler) contract.Handler {
	return func(next contract.Handler) contract.Handler {
		return contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
			req.RemoteIP = ResolveClientIP(req, proxies)
			return next.Handle(ctx, req, sink)
		})
	}
}

// ResolveClientIP applies the trusted proxy rules to one request.
func ResolveClientIP(req *contract.Request, proxies *options.ProxySet) string {
	if req == nil {
		return ""
	}
	if proxies == nil || proxies.Len() == 0 || !proxies.Contains(req.RemoteIP) {
		return req.RemoteIP
	}

	chain := forwardedChain(req)
	// Walk from the nearest hop outwards. The first address that is not itself a
	// trusted proxy is the client.
	for i := len(chain) - 1; i >= 0; i-- {
		candidate := strings.TrimSpace(chain[i])
		if candidate == "" {
			continue
		}
		if proxies.Contains(candidate) {
			continue
		}
		return candidate
	}
	if len(chain) > 0 {
		return strings.TrimSpace(chain[0])
	}
	return req.RemoteIP
}

// forwardedChain returns the X-Forwarded-For and Forwarded entries in order.
func forwardedChain(req *contract.Request) []string {
	if raw := req.Header("X-Forwarded-For"); raw != "" {
		parts := strings.Split(raw, ",")
		out := make([]string, 0, len(parts))
		for _, part := range parts {
			out = append(out, strings.TrimSpace(part))
		}
		return out
	}
	if raw := req.Header("Forwarded"); raw != "" {
		var out []string
		for _, part := range strings.Split(raw, ",") {
			for _, field := range strings.Split(part, ";") {
				key, value, ok := strings.Cut(strings.TrimSpace(field), "=")
				if !ok || !strings.EqualFold(key, "for") {
					continue
				}
				out = append(out, strings.Trim(strings.TrimSpace(value), `"`))
			}
		}
		return out
	}
	return nil
}

// Delayer adds a jittered pause so the box feels like a real database rather
// than a static file server.
type Delayer struct {
	min  time.Duration
	max  time.Duration
	mu   sync.Mutex
	seed uint64
}

// NewDelayer returns a delayer bounded by the given window.
func NewDelayer(min, max time.Duration) *Delayer {
	seed := uint64(time.Now().UnixNano())
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err == nil {
		seed = binary.BigEndian.Uint64(buf[:])
	}
	if seed == 0 {
		seed = 0x9e3779b97f4a7c15
	}
	return &Delayer{min: min, max: max, seed: seed}
}

// Next returns the next pause.
func (d *Delayer) Next() time.Duration {
	if d == nil || d.max <= 0 {
		return 0
	}
	if d.max <= d.min {
		return d.min
	}
	d.mu.Lock()
	d.seed ^= d.seed << 13
	d.seed ^= d.seed >> 7
	d.seed ^= d.seed << 17
	value := d.seed
	d.mu.Unlock()

	return d.min + time.Duration(value%uint64(d.max-d.min))
}

// Delay sleeps for the delayer's next interval.
func Delay(d *Delayer) func(contract.Handler) contract.Handler {
	return func(next contract.Handler) contract.Handler {
		return contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
			if wait := d.Next(); wait > 0 {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(wait):
				}
			}
			return next.Handle(ctx, req, sink)
		})
	}
}

// Recover turns a handler panic into an error so the evidence layer still sees
// the request. A honeypot that dies on a malformed payload is a honeypot that
// stops collecting.
func Recover(report func(error)) func(contract.Handler) contract.Handler {
	return func(next contract.Handler) contract.Handler {
		return contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) (err error) {
			defer func() {
				if recovered := recover(); recovered != nil {
					panicErr := fmt.Errorf("middleware: recovered panic: %v", recovered)
					if report != nil {
						report(panicErr)
					}
					err = contract.Errorf(500, "%s", panicErr.Error())
				}
			}()
			return next.Handle(ctx, req, sink)
		})
	}
}

// NewID returns a hex identifier of n random bytes.
func NewID(n int) string {
	if n <= 0 {
		n = 8
	}
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		// A failure here would only cost us a session grouping, so fall back to
		// the clock rather than refusing the request.
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf)
}
