package site_test

import (
	"context"
	"strings"
	"testing"

	"major666/internal/brand"
	"major666/internal/core/contract"
	"major666/internal/core/contract/contracttest"
	"major666/internal/core/options"
	"major666/internal/core/router"
	"major666/internal/core/site"
	"major666/internal/core/tarpit"
)

type harness struct {
	router *router.Router
	brand  *brand.Brand
	opts   options.Options
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	opts := options.DefaultOptions()
	br := brand.New(opts)
	tp := tarpit.New(options.TarpitOff, 1)
	r := router.New()
	site.New(br, tp, opts).Register(r)
	return &harness{router: r, brand: br, opts: opts}
}

func (h *harness) get(t *testing.T, path string) *contracttest.MemorySink {
	t.Helper()
	sink := contracttest.NewMemorySink()
	req := &contract.Request{Method: "GET", Path: path, Headers: contract.NewHeaders()}
	if err := h.router.Handle(context.Background(), req, sink); err != nil {
		t.Fatalf("GET %s returned an error: %v", path, err)
	}
	return sink
}

func TestLandingPage(t *testing.T) {
	h := newHarness(t)
	sink := h.get(t, "/")

	if sink.Status() != 200 {
		t.Fatalf("status = %d, want 200", sink.Status())
	}
	body := sink.Body()
	for _, want := range []string{h.opts.BrandName, h.opts.BrandTagline, "<!DOCTYPE html>", "Models", "Fleet"} {
		if !strings.Contains(body, want) {
			t.Fatalf("the landing page is missing %q", want)
		}
	}
	if got := sink.HeaderValue("Content-Type"); !strings.HasPrefix(got, "text/html") {
		t.Fatalf("Content-Type = %q", got)
	}
}

func TestPricingPageUsesTheCatalog(t *testing.T) {
	h := newHarness(t)
	sink := h.get(t, "/pricing")
	body := sink.Body()

	if sink.Status() != 200 {
		t.Fatalf("status = %d, want 200", sink.Status())
	}
	for _, model := range h.brand.Models {
		if !strings.Contains(body, model.ID) {
			t.Fatalf("the pricing page is missing model %q", model.ID)
		}
	}
	for _, sku := range h.brand.GPUs {
		if !strings.Contains(body, sku.ID) {
			t.Fatalf("the pricing page is missing GPU shape %q", sku.ID)
		}
	}
}

func TestStatusPageShowsTheFleet(t *testing.T) {
	h := newHarness(t)
	sink := h.get(t, "/status")
	body := sink.Body()

	if sink.Status() != 200 {
		t.Fatalf("status = %d, want 200", sink.Status())
	}
	nodes := h.brand.Fleet()
	if len(nodes) == 0 {
		t.Fatal("the fleet is empty")
	}
	for _, node := range nodes {
		if !strings.Contains(body, node.Host) {
			t.Fatalf("the status page is missing host %q", node.Host)
		}
	}
	if !strings.Contains(body, "Overall") {
		t.Fatal("the status page has no overall state")
	}
}

func TestCustomersPageListsTheRoster(t *testing.T) {
	h := newHarness(t)
	sink := h.get(t, "/customers")
	body := sink.Body()

	if sink.Status() != 200 {
		t.Fatalf("status = %d, want 200", sink.Status())
	}
	for _, customer := range h.brand.Customers {
		if !strings.Contains(body, customer.Name) {
			t.Fatalf("the customer page is missing %q", customer.Name)
		}
	}
}

func TestRobotsDisallowsEverything(t *testing.T) {
	h := newHarness(t)
	sink := h.get(t, "/robots.txt")

	if sink.Status() != 200 {
		t.Fatalf("status = %d, want 200", sink.Status())
	}
	body := sink.Body()
	if !strings.Contains(body, "User-agent: *") || !strings.Contains(body, "Disallow: /") {
		t.Fatalf("robots.txt = %q", body)
	}
}

func TestHealthLeaksNothing(t *testing.T) {
	h := newHarness(t)

	for _, path := range []string{"/healthz", "/health"} {
		sink := h.get(t, path)
		if sink.Status() != 200 {
			t.Fatalf("%s status = %d", path, sink.Status())
		}
		body := sink.Body()
		if !strings.Contains(body, `"status":"ok"`) {
			t.Fatalf("%s body = %q", path, body)
		}
		for _, secret := range []string{h.opts.BrandDomain, "seed", "instance", "credential", "password"} {
			if strings.Contains(strings.ToLower(body), strings.ToLower(secret)) {
				t.Fatalf("%s leaks %q", path, secret)
			}
		}
	}
}

func TestUnknownPageIsNotFound(t *testing.T) {
	h := newHarness(t)
	sink := contracttest.NewMemorySink()
	req := &contract.Request{Method: "GET", Path: "/nope", Headers: contract.NewHeaders()}
	err := h.router.Handle(context.Background(), req, sink)
	if err == nil {
		t.Fatal("an unknown page returned no error")
	}
	if status := contract.StatusOf(err); status != 404 {
		t.Fatalf("StatusOf = %d, want 404", status)
	}
}

func TestPagesStayUsableUnderAnAggressiveTarpit(t *testing.T) {
	opts := options.DefaultOptions()
	opts.TarpitLevel = options.TarpitAggressive
	br := brand.New(opts)
	tp := tarpit.New(options.TarpitAggressive, 1)
	r := router.New()
	site.New(br, tp, opts).Register(r)

	for _, path := range []string{"/", "/pricing", "/status", "/customers", "/robots.txt"} {
		sink := contracttest.NewMemorySink()
		req := &contract.Request{Method: "GET", Path: path, Headers: contract.NewHeaders()}
		if err := r.Handle(context.Background(), req, sink); err != nil {
			t.Fatalf("GET %s returned an error: %v", path, err)
		}
		if sink.Status() != 200 {
			t.Fatalf("%s status = %d", path, sink.Status())
		}
		if len(sink.Body()) < 20 {
			t.Fatalf("%s returned only %d bytes", path, len(sink.Body()))
		}
	}
}
