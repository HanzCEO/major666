package router_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"major666/internal/core/contract"
	"major666/internal/core/contract/contracttest"
	"major666/internal/core/router"
)

func ok(body string) contract.HandlerFunc {
	return func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
		return contract.Text(200, body).WriteTo(sink)
	}
}

func serve(t *testing.T, r *router.Router, method, path string) *contracttest.MemorySink {
	t.Helper()
	sink := contracttest.NewMemorySink()
	req := &contract.Request{Method: method, Path: path, Headers: contract.NewHeaders()}
	if err := r.Handle(context.Background(), req, sink); err != nil {
		var handlerErr *contract.Error
		if errors.As(err, &handlerErr) {
			_ = contract.Text(handlerErr.Status, handlerErr.Error()).WriteTo(sink)
			return sink
		}
		t.Fatalf("Handle returned an error: %v", err)
	}
	return sink
}

func TestStaticRouteMatching(t *testing.T) {
	r := router.New()
	r.Get("/", ok("home"))
	r.Get("/pricing", ok("pricing"))
	r.Get("/status", ok("status"))

	if got := serve(t, r, "GET", "/").Body(); got != "home" {
		t.Fatalf("GET / returned %q", got)
	}
	if got := serve(t, r, "GET", "/pricing").Body(); got != "pricing" {
		t.Fatalf("GET /pricing returned %q", got)
	}
	// A trailing slash must not create a different page.
	if got := serve(t, r, "GET", "/pricing/").Body(); got != "pricing" {
		t.Fatalf("GET /pricing/ returned %q", got)
	}
}

func TestMethodMismatchFallsThrough(t *testing.T) {
	r := router.New()
	r.Get("/admin/login", ok("form"))

	sink := serve(t, r, "POST", "/admin/login")
	if sink.Status() != 404 {
		t.Fatalf("POST to a GET only route returned %d, want 404", sink.Status())
	}
}

func TestAnyMatchesEveryVerb(t *testing.T) {
	r := router.New()
	r.Any("/catch", ok("caught"))

	for _, method := range []string{"GET", "POST", "PUT", "DELETE", "PATCH"} {
		if got := serve(t, r, method, "/catch").Body(); got != "caught" {
			t.Fatalf("%s /catch returned %q", method, got)
		}
	}
}

func TestParameterCapture(t *testing.T) {
	r := router.New()
	var captured string
	var route string
	r.Get("/v1/models/:id", contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
		captured = req.Param("id")
		route = req.Route
		return nil
	}))

	serve(t, r, "GET", "/v1/models/kestrel-merlin-70b")
	if captured != "kestrel-merlin-70b" {
		t.Fatalf("captured %q", captured)
	}
	if route != "/v1/models/:id" {
		t.Fatalf("route = %q", route)
	}
}

func TestParameterRouteDoesNotMatchExtraSegments(t *testing.T) {
	r := router.New()
	r.Get("/v1/models/:id", ok("model"))

	if sink := serve(t, r, "GET", "/v1/models/a/b"); sink.Status() != 404 {
		t.Fatalf("extra segment returned %d, want 404", sink.Status())
	}
}

func TestCaseInsensitiveLiterals(t *testing.T) {
	r := router.New()
	r.Get("/Pricing", ok("pricing"))

	if got := serve(t, r, "GET", "/pricing").Body(); got != "pricing" {
		t.Fatalf("case insensitive match failed, got %q", got)
	}
}

func TestNotFoundHandlerOverride(t *testing.T) {
	r := router.New()
	r.NotFound(contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
		return contract.Text(418, "nothing here").WriteTo(sink)
	}))

	sink := serve(t, r, "GET", "/missing")
	if sink.Status() != 418 {
		t.Fatalf("status = %d, want 418", sink.Status())
	}
}

func TestMiddlewareRunsInOrder(t *testing.T) {
	r := router.New()
	var trace []string

	tag := func(name string) router.Middleware {
		return func(next contract.Handler) contract.Handler {
			return contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
				trace = append(trace, name)
				return next.Handle(ctx, req, sink)
			})
		}
	}

	r.Use(tag("first"), tag("second"), tag("third"))
	r.Get("/", contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
		trace = append(trace, "handler")
		return nil
	}))

	serve(t, r, "GET", "/")

	want := []string{"first", "second", "third", "handler"}
	if len(trace) != len(want) {
		t.Fatalf("trace = %v, want %v", trace, want)
	}
	for i := range want {
		if trace[i] != want[i] {
			t.Fatalf("trace = %v, want %v", trace, want)
		}
	}
}

func TestMiddlewareCanShortCircuit(t *testing.T) {
	r := router.New()
	r.Use(func(next contract.Handler) contract.Handler {
		return contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
			return contract.Text(403, "blocked").WriteTo(sink)
		})
	})
	r.Get("/", ok("reached"))

	if got := serve(t, r, "GET", "/").Body(); got != "blocked" {
		t.Fatalf("short circuit failed, got %q", got)
	}
}

func TestHandlerErrorPropagates(t *testing.T) {
	r := router.New()
	r.Get("/boom", contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
		return contract.Errorf(503, "upstream gone")
	}))

	sink := contracttest.NewMemorySink()
	req := &contract.Request{Method: "GET", Path: "/boom", Headers: contract.NewHeaders()}
	err := r.Handle(context.Background(), req, sink)
	if err == nil {
		t.Fatal("the handler error was swallowed")
	}
	if status := contract.StatusOf(err); status != 503 {
		t.Fatalf("StatusOf = %d, want 503", status)
	}
}

func TestPatternsListing(t *testing.T) {
	r := router.New()
	r.Get("/a", ok("a"))
	r.Post("/b", ok("b"))

	patterns := r.Patterns()
	if len(patterns) != 2 {
		t.Fatalf("Patterns returned %d entries", len(patterns))
	}
	joined := strings.Join(patterns, ",")
	if !strings.Contains(joined, "GET /a") || !strings.Contains(joined, "POST /b") {
		t.Fatalf("Patterns = %v", patterns)
	}
}

func TestNilHandlerIsIgnored(t *testing.T) {
	r := router.New()
	r.Get("/nothing", nil)
	if sink := serve(t, r, "GET", "/nothing"); sink.Status() != 404 {
		t.Fatalf("a nil handler was registered, status = %d", sink.Status())
	}
}

func TestCatchAllMatchesRemainingSegments(t *testing.T) {
	r := router.New()
	r.Get("/specific", ok("specific"))
	r.Any("/*", ok("catch all"))

	if got := serve(t, r, "GET", "/specific").Body(); got != "specific" {
		t.Fatalf("the specific route lost to the catch all, got %q", got)
	}
	for _, path := range []string{"/.env", "/static/.env", "/.well-known/security.txt", "/a/b/c/d"} {
		if got := serve(t, r, "GET", path).Body(); got != "catch all" {
			t.Fatalf("%s returned %q, want the catch all", path, got)
		}
	}
}

func TestCatchAllExposesTheRemainder(t *testing.T) {
	r := router.New()
	var captured string
	r.Any("/*", contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
		captured = req.Param("path")
		return nil
	}))

	serve(t, r, "GET", "/deep/nested/file.txt")
	if captured != "deep/nested/file.txt" {
		t.Fatalf("the remainder is %q", captured)
	}
}

func TestCatchAllDoesNotSwallowTheRoot(t *testing.T) {
	r := router.New()
	r.Get("/", ok("home"))
	r.Any("/*", ok("catch all"))

	if got := serve(t, r, "GET", "/").Body(); got != "home" {
		t.Fatalf("the root returned %q", got)
	}
}
