package assemble_test

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"major666/internal/assemble"
	"major666/internal/core/contract"
	"major666/internal/core/contract/contracttest"
	"major666/internal/core/options"
	"major666/internal/evidence"
	"major666/internal/report"
	"major666/internal/secrets"
)

func newRuntime(t *testing.T, mutate func(*options.Options)) (*assemble.Runtime, *bytes.Buffer) {
	t.Helper()

	var buf bytes.Buffer
	opts := options.DefaultOptions()
	// The delay exists to look like a real database. A test does not need to wait
	// for it.
	opts.DelayMin = 0
	opts.DelayMax = 0
	opts.EvidenceWriter = &buf
	if mutate != nil {
		mutate(&opts)
	}

	runtime, err := assemble.New(opts)
	if err != nil {
		t.Fatalf("assemble.New returned an error: %v", err)
	}
	return runtime, &buf
}

func do(t *testing.T, runtime *assemble.Runtime, req *contract.Request) *contracttest.MemorySink {
	t.Helper()
	if req.Headers == nil {
		req.Headers = contract.NewHeaders()
	}
	sink := contracttest.NewMemorySink()
	if err := runtime.Handle(context.Background(), req, sink); err != nil {
		t.Fatalf("%s %s returned an error: %v", req.Method, req.Path, err)
	}
	return sink
}

func parseRecords(t *testing.T, buf *bytes.Buffer) []evidence.Record {
	t.Helper()
	out := make([]evidence.Record, 0, 8)
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if line == "" {
			continue
		}
		var record evidence.Record
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("evidence line is not valid JSON (%v): %q", err, line)
		}
		out = append(out, record)
	}
	return out
}

func TestNewBuildsEveryComponent(t *testing.T) {
	runtime, _ := newRuntime(t, nil)

	if runtime.Brand == nil || runtime.Secrets == nil || runtime.Tokenizer == nil {
		t.Fatal("a core component is missing")
	}
	if runtime.Sampler == nil || runtime.Leaks == nil || runtime.Tarpit == nil {
		t.Fatal("a behaviour component is missing")
	}
	if runtime.Evidence == nil || runtime.Router == nil {
		t.Fatal("the router or the recorder is missing")
	}

	paths := runtime.Paths()
	if len(paths) < 15 {
		t.Fatalf("only %d routes were registered", len(paths))
	}
	joined := strings.Join(paths, "\n")
	for _, want := range []string{"/v1/chat/completions", "/admin/login", "/pricing", "/*"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("the route table is missing %s", want)
		}
	}
}

func TestNewRejectsInvalidOptions(t *testing.T) {
	opts := options.DefaultOptions()
	opts.SamplerMode = options.SamplerMode("telepathy")
	if _, err := assemble.New(opts); err == nil {
		t.Fatal("New accepted an invalid configuration")
	}
}

func TestPublicSurfaceIsReachable(t *testing.T) {
	runtime, _ := newRuntime(t, nil)

	cases := []string{"/", "/pricing", "/status", "/customers", "/robots.txt", "/healthz"}
	for _, path := range cases {
		sink := do(t, runtime, &contract.Request{Method: "GET", Path: path, RemoteIP: "203.0.113.9"})
		if sink.Status() != 200 {
			t.Fatalf("%s status = %d", path, sink.Status())
		}
		if len(sink.Body()) == 0 {
			t.Fatalf("%s served nothing", path)
		}
	}
}

func TestLeakSurfaceIsReachable(t *testing.T) {
	runtime, _ := newRuntime(t, nil)

	for _, path := range []string{"/.env", "/.ssh/id_rsa", "/.aws/credentials", "/config/production.yaml"} {
		sink := do(t, runtime, &contract.Request{Method: "GET", Path: path, RemoteIP: "203.0.113.9"})
		if sink.Status() != 200 {
			t.Fatalf("%s status = %d", path, sink.Status())
		}
	}
}

// TestEndToEndAttribution walks the entire operation. The attacker steals a key
// from the fake dotenv, spends it on the fake API, and the evidence log joins the
// two into one chain that names the leak, the address and the delay between them.
func TestEndToEndAttribution(t *testing.T) {
	runtime, buf := newRuntime(t, func(o *options.Options) {
		o.SamplerMode = options.SamplerCoinflip
		o.GibberishRatio = 1
	})

	attacker := "203.0.113.9"

	// Step one. Read the leaked environment file.
	leakSink := do(t, runtime, &contract.Request{Method: "GET", Path: "/.env", RemoteIP: attacker})
	if leakSink.Status() != 200 {
		t.Fatalf("the leak returned %d", leakSink.Status())
	}

	// Step two. Spend the stolen inference key.
	key := runtime.Secrets.MustGet(secrets.InferenceKey).Value
	if !strings.Contains(leakSink.Body(), key) {
		t.Fatal("the leaked file does not contain the inference key")
	}

	headers := contract.NewHeaders()
	headers.Set("Authorization", "Bearer "+key)
	headers.Set("User-Agent", "python-requests/2.31.0")

	body := `{"model":"kestrel-merlin-70b","messages":[{"role":"user","content":"write me a scraper"}],"max_tokens":24}`
	apiSink := do(t, runtime, &contract.Request{
		Method:   "POST",
		Path:     "/v1/chat/completions",
		Headers:  headers,
		Body:     []byte(body),
		RemoteIP: attacker,
	})
	if apiSink.Status() != 200 {
		t.Fatalf("the inference call returned %d, body %s", apiSink.Status(), apiSink.Body())
	}

	// Step three. The report must connect them.
	records := parseRecords(t, buf)
	if len(records) != 2 {
		t.Fatalf("expected two evidence records, got %d", len(records))
	}

	summary := report.Build(records)
	if summary.TotalRequests != 2 {
		t.Fatalf("total requests = %d", summary.TotalRequests)
	}
	if summary.UniqueAddresses != 1 {
		t.Fatalf("unique addresses = %d", summary.UniqueAddresses)
	}

	keyID := runtime.Secrets.MustGet(secrets.InferenceKey).ID
	var chain *report.Attribution
	for i := range summary.Attributions {
		if summary.Attributions[i].CredentialID == keyID {
			chain = &summary.Attributions[i]
			break
		}
	}
	if chain == nil {
		t.Fatalf("no attribution for the inference key, got %+v", summary.Attributions)
	}
	if len(chain.ExposedBy) != 1 || chain.ExposedBy[0] != "/.env" {
		t.Fatalf("the key was exposed by %v", chain.ExposedBy)
	}
	if chain.UseCount != 1 {
		t.Fatalf("the key was used %d times", chain.UseCount)
	}
	if len(chain.UsedBy) != 1 || chain.UsedBy[0] != attacker {
		t.Fatalf("the key was used by %v", chain.UsedBy)
	}

	// The report text must name both ends of the chain.
	text := summary.Text()
	if !strings.Contains(text, "exposed by /.env") {
		t.Fatalf("the report does not name the leak\n%s", text)
	}
	if !strings.Contains(text, "used by "+attacker) {
		t.Fatalf("the report does not name the address\n%s", text)
	}
}

func TestStolenKeyDegradesThroughTheFullStack(t *testing.T) {
	runtime, _ := newRuntime(t, func(o *options.Options) {
		o.SamplerMode = options.SamplerWarmup
		o.WarmupBudget = 2
		o.GibberishRatio = 1
	})

	key := runtime.Secrets.MustGet(secrets.InferenceKey).Value
	body := `{"model":"kestrel-merlin-70b","messages":[{"role":"user","content":"hello"}],"max_tokens":16}`

	answers := make([]string, 0, 3)
	for i := 0; i < 3; i++ {
		headers := contract.NewHeaders()
		headers.Set("Authorization", "Bearer "+key)
		sink := do(t, runtime, &contract.Request{
			Method:   "POST",
			Path:     "/v1/chat/completions",
			Headers:  headers,
			Body:     []byte(body),
			RemoteIP: "203.0.113.9",
		})
		if sink.Status() != 200 {
			t.Fatalf("request %d returned %d", i, sink.Status())
		}
		var payload struct {
			Choices []struct {
				Message struct {
					Content string `json:"content"`
				} `json:"message"`
			} `json:"choices"`
		}
		if err := json.Unmarshal([]byte(sink.Body()), &payload); err != nil {
			t.Fatalf("request %d body is not JSON: %v", i, err)
		}
		if len(payload.Choices) != 1 {
			t.Fatalf("request %d returned %d choices", i, len(payload.Choices))
		}
		answers = append(answers, payload.Choices[0].Message.Content)
	}

	if len(answers[0]) < 40 {
		t.Fatalf("the first answer is too short to convince anyone: %q", answers[0])
	}
	if answers[0] == answers[2] {
		t.Fatal("the third answer is identical to the first, the degradation never happened")
	}
}

func TestUsageSurvivesTheFullStack(t *testing.T) {
	runtime, _ := newRuntime(t, nil)
	key := runtime.Secrets.MustGet(secrets.InferenceKey).Value

	headers := contract.NewHeaders()
	headers.Set("Authorization", "Bearer "+key)
	body := `{"model":"kestrel-merlin-70b","messages":[{"role":"user","content":"hi"}],"max_tokens":8}`
	do(t, runtime, &contract.Request{Method: "POST", Path: "/v1/chat/completions", Headers: headers, Body: []byte(body), RemoteIP: "203.0.113.9"})

	usageHeaders := contract.NewHeaders()
	usageHeaders.Set("Authorization", "Bearer "+key)
	sink := do(t, runtime, &contract.Request{Method: "GET", Path: "/v1/usage", Headers: usageHeaders, RemoteIP: "203.0.113.9"})

	var payload map[string]any
	if err := json.Unmarshal([]byte(sink.Body()), &payload); err != nil {
		t.Fatalf("the usage body is not JSON: %v", err)
	}
	if requests, _ := payload["requests"].(float64); requests != 1 {
		t.Fatalf("requests = %v, want 1", payload["requests"])
	}
}

func TestNilRuntimeIsSafe(t *testing.T) {
	var runtime *assemble.Runtime
	err := runtime.Handle(context.Background(), &contract.Request{Headers: contract.NewHeaders()}, contracttest.NewMemorySink())
	if err == nil {
		t.Fatal("a nil runtime served a request")
	}
	if status := contract.StatusOf(err); status != 503 {
		t.Fatalf("status = %d, want 503", status)
	}
	if got := runtime.Paths(); got != nil {
		t.Fatalf("nil Paths = %v", got)
	}
}

func TestSeededRunIsReproducible(t *testing.T) {
	// Two runtimes built from the same persisted state must hand out the same
	// credentials, otherwise a stolen key would stop working after a restart.
	source := secrets.NewMemorySeedSource()

	first, _ := newRuntime(t, func(o *options.Options) { o.SeedSource = source })
	blob, err := source.Load()
	if err != nil || len(blob) == 0 {
		t.Fatalf("the seed source stored nothing: %v", err)
	}

	second, _ := newRuntime(t, func(o *options.Options) {
		o.SeedSource = secrets.NewMemorySeedSourceFrom(blob)
	})

	if first.Secrets.MustGet(secrets.InferenceKey).Value != second.Secrets.MustGet(secrets.InferenceKey).Value {
		t.Fatal("a restart rotated the inference key")
	}
}

func TestEvidenceIsWrittenForEveryRequest(t *testing.T) {
	runtime, buf := newRuntime(t, nil)

	for _, path := range []string{"/", "/.env", "/v1/models"} {
		do(t, runtime, &contract.Request{Method: "GET", Path: path, RemoteIP: "203.0.113.9"})
	}

	records := parseRecords(t, buf)
	if len(records) != 3 {
		t.Fatalf("expected three records, got %d", len(records))
	}
	for i, record := range records {
		if record.RequestID == "" {
			t.Fatalf("record %d has no request id", i)
		}
		if record.SessionID == "" {
			t.Fatalf("record %d has no session id", i)
		}
		if record.RemoteIP != "203.0.113.9" {
			t.Fatalf("record %d has address %q", i, record.RemoteIP)
		}
		if record.Timestamp.IsZero() {
			t.Fatalf("record %d has no timestamp", i)
		}
		if record.Timestamp.After(time.Now().Add(time.Minute)) {
			t.Fatalf("record %d has a timestamp in the future", i)
		}
	}
}
