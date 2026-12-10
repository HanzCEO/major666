package leakserve_test

import (
	"context"
	"strings"
	"testing"

	"major666/internal/brand"
	"major666/internal/core/contract"
	"major666/internal/core/contract/contracttest"
	"major666/internal/core/leakserve"
	"major666/internal/core/options"
	"major666/internal/core/router"
	"major666/internal/leak"
	"major666/internal/secrets"
)

func newHandler(t *testing.T) (*leakserve.Handler, *secrets.Set) {
	t.Helper()
	opts := options.DefaultOptions()
	set, err := secrets.Generate(opts)
	if err != nil {
		t.Fatalf("secrets.Generate returned an error: %v", err)
	}
	return leakserve.New(leak.New(brand.New(opts), set, opts)), set
}

func TestServesTheDotEnvAndStampsExposure(t *testing.T) {
	handler, set := newHandler(t)

	req := &contract.Request{Method: "GET", Path: "/.env", Headers: contract.NewHeaders()}
	sink := contracttest.NewMemorySink()
	if err := handler.Serve(context.Background(), req, sink); err != nil {
		t.Fatalf("Serve returned an error: %v", err)
	}

	if sink.Status() != 200 {
		t.Fatalf("status = %d, want 200", sink.Status())
	}
	body := sink.Body()
	if !strings.Contains(body, "APP_KEY=") {
		t.Fatalf("the body does not look like a dotenv file: %q", body)
	}
	if !strings.Contains(body, set.MustGet(secrets.InferenceKey).Value) {
		t.Fatal("the served dotenv does not contain the inference key")
	}

	if len(req.ExposedCredentials) == 0 {
		t.Fatal("the handler did not stamp the exposed credential ids")
	}
	if !strings.HasPrefix(req.MatchedRule, "leak/") {
		t.Fatalf("matched rule = %q", req.MatchedRule)
	}
}

func TestServesDeepPaths(t *testing.T) {
	handler, _ := newHandler(t)

	cases := map[string]string{
		"/.env":                       "APP_KEY=",
		"/static/.env":                "APP_KEY=",
		"/config/production.yaml":     "database",
		"/.git/config":                "[remote \"origin\"]",
		"/.ssh/id_rsa":                "BEGIN RSA PRIVATE KEY",
		"/.aws/credentials":           "aws_access_key_id",
		"/docker-compose.yml":         "services",
		"/backup/2026-01-01-x.sql.gz": "",
		"/.well-known/security.txt":   "Contact",
	}

	for path, want := range cases {
		req := &contract.Request{Method: "GET", Path: path, Headers: contract.NewHeaders()}
		sink := contracttest.NewMemorySink()
		if err := handler.Serve(context.Background(), req, sink); err != nil {
			t.Fatalf("%s returned an error: %v", path, err)
		}
		if sink.Status() != 200 {
			t.Fatalf("%s status = %d, want 200", path, sink.Status())
		}
		if len(sink.Body()) == 0 {
			t.Fatalf("%s served nothing", path)
		}
		if want != "" && !strings.Contains(sink.Body(), want) {
			t.Fatalf("%s body is missing %q", path, want)
		}
	}
}

func TestUnknownPathIsNotFound(t *testing.T) {
	handler, _ := newHandler(t)

	for _, path := range []string{"/", "/index.html", "/nothing/here"} {
		req := &contract.Request{Method: "GET", Path: path, Headers: contract.NewHeaders()}
		err := handler.Serve(context.Background(), req, contracttest.NewMemorySink())
		if err == nil {
			t.Fatalf("%s returned no error", path)
		}
		if status := contract.StatusOf(err); status != 404 {
			t.Fatalf("%s status = %d, want 404", path, status)
		}
	}
}

func TestRegisterMountsACatchAllBehindSpecificRoutes(t *testing.T) {
	handler, _ := newHandler(t)

	r := router.New()
	r.Get("/pricing", contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
		return contract.Text(200, "the real pricing page").WriteTo(sink)
	}))
	handler.Register(r)

	// The specific route must still win.
	sink := contracttest.NewMemorySink()
	req := &contract.Request{Method: "GET", Path: "/pricing", Headers: contract.NewHeaders()}
	if err := r.Handle(context.Background(), req, sink); err != nil {
		t.Fatalf("GET /pricing returned an error: %v", err)
	}
	if got := sink.Body(); got != "the real pricing page" {
		t.Fatalf("/pricing returned %q", got)
	}

	// A deep leak path must reach the catch all.
	sink = contracttest.NewMemorySink()
	req = &contract.Request{Method: "GET", Path: "/.well-known/security.txt", Headers: contract.NewHeaders()}
	if err := r.Handle(context.Background(), req, sink); err != nil {
		t.Fatalf("GET the security file returned an error: %v", err)
	}
	if !strings.Contains(sink.Body(), "Contact") {
		t.Fatalf("the catch all served %q", sink.Body())
	}
}

func TestNilHandlerIsSafe(t *testing.T) {
	var handler *leakserve.Handler
	req := &contract.Request{Method: "GET", Path: "/.env", Headers: contract.NewHeaders()}
	if err := handler.Serve(context.Background(), req, contracttest.NewMemorySink()); err == nil {
		t.Fatal("a nil handler served a request")
	}
	handler.Register(router.New())
}
