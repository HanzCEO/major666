package middleware_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"major666/internal/core/contract"
	"major666/internal/core/contract/contracttest"
	"major666/internal/core/middleware"
	"major666/internal/core/options"
)

func run(t *testing.T, handler contract.Handler, req *contract.Request) (*contracttest.MemorySink, error) {
	t.Helper()
	if req.Headers == nil {
		req.Headers = contract.NewHeaders()
	}
	sink := contracttest.NewMemorySink()
	err := handler.Handle(context.Background(), req, sink)
	return sink, err
}

func TestRequestIDAssignsAndEchoes(t *testing.T) {
	var seen string
	handler := middleware.RequestID(contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
		seen = req.RequestID
		return nil
	}))

	sink, err := run(t, handler, &contract.Request{})
	if err != nil {
		t.Fatalf("handler returned an error: %v", err)
	}
	if seen == "" {
		t.Fatal("no request id was assigned")
	}
	if got := sink.HeaderValue("X-Request-Id"); got != seen {
		t.Fatalf("header X-Request-Id = %q, want %q", got, seen)
	}
}

func TestRequestIDKeepsTransportSuppliedValue(t *testing.T) {
	var seen string
	handler := middleware.RequestID(contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
		seen = req.RequestID
		return nil
	}))

	if _, err := run(t, handler, &contract.Request{RequestID: "supplied"}); err != nil {
		t.Fatalf("handler returned an error: %v", err)
	}
	if seen != "supplied" {
		t.Fatalf("request id = %q, want the transport supplied value", seen)
	}
}

func TestSessionIssuesACookieThenReusesIt(t *testing.T) {
	var seen []string
	handler := middleware.Session(contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
		seen = append(seen, req.SessionID)
		return nil
	}))

	first, err := run(t, handler, &contract.Request{})
	if err != nil {
		t.Fatalf("handler returned an error: %v", err)
	}
	cookie := first.HeaderValue("Set-Cookie")
	if !strings.HasPrefix(cookie, middleware.SessionCookie+"=") {
		t.Fatalf("Set-Cookie = %q", cookie)
	}
	if !strings.Contains(cookie, "HttpOnly") {
		t.Fatalf("session cookie is missing HttpOnly: %q", cookie)
	}
	assigned := seen[0]
	if assigned == "" {
		t.Fatal("no session id was assigned")
	}

	headers := contract.NewHeaders()
	headers.Set("Cookie", middleware.SessionCookie+"="+assigned)
	second, err := run(t, handler, &contract.Request{Headers: headers})
	if err != nil {
		t.Fatalf("handler returned an error: %v", err)
	}
	if seen[1] != assigned {
		t.Fatalf("session id = %q, want the cookie value %q", seen[1], assigned)
	}
	if got := second.HeaderValue("Set-Cookie"); got != "" {
		t.Fatalf("a returning session was re-issued a cookie: %q", got)
	}
}

func TestClientIPIgnoresForwardedHeaderFromAnUntrustedPeer(t *testing.T) {
	proxies, err := options.NewProxySet([]string{"10.0.0.0/8"})
	if err != nil {
		t.Fatalf("NewProxySet returned an error: %v", err)
	}

	var seen string
	handler := middleware.ClientIP(proxies)(contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
		seen = req.RemoteIP
		return nil
	}))

	headers := contract.NewHeaders()
	headers.Set("X-Forwarded-For", "1.2.3.4")
	if _, err := run(t, handler, &contract.Request{RemoteIP: "203.0.113.7", Headers: headers}); err != nil {
		t.Fatalf("handler returned an error: %v", err)
	}
	if seen != "203.0.113.7" {
		t.Fatalf("RemoteIP = %q, want the real peer address", seen)
	}
}

func TestClientIPTrustsAForwardedHeaderFromAProxy(t *testing.T) {
	proxies, err := options.NewProxySet([]string{"10.0.0.0/8"})
	if err != nil {
		t.Fatalf("NewProxySet returned an error: %v", err)
	}

	var seen string
	handler := middleware.ClientIP(proxies)(contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
		seen = req.RemoteIP
		return nil
	}))

	headers := contract.NewHeaders()
	headers.Set("X-Forwarded-For", "1.2.3.4, 10.1.1.1")
	if _, err := run(t, handler, &contract.Request{RemoteIP: "10.0.0.5", Headers: headers}); err != nil {
		t.Fatalf("handler returned an error: %v", err)
	}
	if seen != "1.2.3.4" {
		t.Fatalf("RemoteIP = %q, want the client address from the chain", seen)
	}
}

func TestClientIPRejectsASpoofedLeftmostEntry(t *testing.T) {
	proxies, err := options.NewProxySet([]string{"10.0.0.0/8"})
	if err != nil {
		t.Fatalf("NewProxySet returned an error: %v", err)
	}

	var seen string
	handler := middleware.ClientIP(proxies)(contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
		seen = req.RemoteIP
		return nil
	}))

	// The attacker prepends a fake address. The real client is the rightmost
	// untrusted hop.
	headers := contract.NewHeaders()
	headers.Set("X-Forwarded-For", "9.9.9.9, 198.51.100.4")
	if _, err := run(t, handler, &contract.Request{RemoteIP: "10.0.0.5", Headers: headers}); err != nil {
		t.Fatalf("handler returned an error: %v", err)
	}
	if seen != "198.51.100.4" {
		t.Fatalf("RemoteIP = %q, want the nearest untrusted hop", seen)
	}
}

func TestClientIPHandlesTheForwardedHeader(t *testing.T) {
	proxies, err := options.NewProxySet([]string{"10.0.0.0/8"})
	if err != nil {
		t.Fatalf("NewProxySet returned an error: %v", err)
	}
	headers := contract.NewHeaders()
	headers.Set("Forwarded", `for=192.0.2.60;proto=https, for="10.9.9.9"`)
	req := &contract.Request{RemoteIP: "10.0.0.5", Headers: headers}
	if got := middleware.ResolveClientIP(req, proxies); got != "192.0.2.60" {
		t.Fatalf("ResolveClientIP = %q, want 192.0.2.60", got)
	}
}

func TestClientIPWithoutProxiesIsANoOp(t *testing.T) {
	headers := contract.NewHeaders()
	headers.Set("X-Forwarded-For", "1.2.3.4")
	req := &contract.Request{RemoteIP: "203.0.113.7", Headers: headers}
	if got := middleware.ResolveClientIP(req, nil); got != "203.0.113.7" {
		t.Fatalf("ResolveClientIP = %q, want the peer address", got)
	}
	if got := middleware.ResolveClientIP(nil, nil); got != "" {
		t.Fatalf("ResolveClientIP(nil) = %q", got)
	}
}

func TestRecoverTurnsAPanicIntoAnError(t *testing.T) {
	var reported error
	handler := middleware.Recover(func(err error) { reported = err })(
		contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
			panic("handler exploded")
		}),
	)

	_, err := run(t, handler, &contract.Request{})
	if err == nil {
		t.Fatal("the panic was not converted into an error")
	}
	if status := contract.StatusOf(err); status != 500 {
		t.Fatalf("StatusOf = %d, want 500", status)
	}
	if reported == nil {
		t.Fatal("the reporter was not called")
	}
	if !strings.Contains(err.Error(), "handler exploded") {
		t.Fatalf("error %q does not mention the panic", err.Error())
	}
}

func TestRecoverPassesNormalReturnsThrough(t *testing.T) {
	handler := middleware.Recover(nil)(
		contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
			return contract.Text(200, "fine").WriteTo(sink)
		}),
	)
	sink, err := run(t, handler, &contract.Request{})
	if err != nil {
		t.Fatalf("handler returned an error: %v", err)
	}
	if got := sink.Body(); got != "fine" {
		t.Fatalf("body = %q", got)
	}
}

func TestDelayIsBounded(t *testing.T) {
	delayer := middleware.NewDelayer(2*time.Millisecond, 6*time.Millisecond)
	for i := 0; i < 50; i++ {
		wait := delayer.Next()
		if wait < 2*time.Millisecond || wait >= 6*time.Millisecond {
			t.Fatalf("Next returned %v, outside the window", wait)
		}
	}

	zero := middleware.NewDelayer(0, 0)
	if got := zero.Next(); got != 0 {
		t.Fatalf("zero delayer returned %v", got)
	}
	var nilDelayer *middleware.Delayer
	if got := nilDelayer.Next(); got != 0 {
		t.Fatalf("nil delayer returned %v", got)
	}
}

func TestDelayMiddlewareSleepsAndCallsThrough(t *testing.T) {
	delayer := middleware.NewDelayer(time.Millisecond, 2*time.Millisecond)
	var called bool
	handler := middleware.Delay(delayer)(contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
		called = true
		return nil
	}))

	start := time.Now()
	if _, err := run(t, handler, &contract.Request{}); err != nil {
		t.Fatalf("handler returned an error: %v", err)
	}
	if !called {
		t.Fatal("the inner handler was never called")
	}
	if elapsed := time.Since(start); elapsed < time.Millisecond {
		t.Fatalf("the delay was skipped, elapsed %v", elapsed)
	}
}

func TestNewIDIsHexAndUnique(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		id := middleware.NewID(8)
		if len(id) != 16 {
			t.Fatalf("NewID(8) returned %q, want 16 hex characters", id)
		}
		if seen[id] {
			t.Fatalf("NewID produced a duplicate: %q", id)
		}
		seen[id] = true
	}
	if got := middleware.NewID(0); len(got) != 16 {
		t.Fatalf("NewID(0) returned %q", got)
	}
}
