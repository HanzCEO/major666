package honeypot_test

// This test lives in the external test package and uses only the public API, so
// it fails if the supported surface is ever broken. It is the guarantee that the
// honeypot really can be embedded in somebody else's program, which the internal
// packages alone could never provide because Go forbids importing them from
// outside this module.

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"major666/honeypot"
)

func newTrap(t *testing.T, mutate func(*honeypot.Options)) (*honeypot.Runtime, *bytes.Buffer) {
	t.Helper()

	var buf bytes.Buffer
	opts := honeypot.DefaultOptions()
	opts.DelayMin = 0
	opts.DelayMax = 0
	opts.EvidenceWriter = &buf
	if mutate != nil {
		mutate(&opts)
	}

	trap, err := honeypot.New(opts)
	if err != nil {
		t.Fatalf("honeypot.New returned an error: %v", err)
	}
	return trap, &buf
}

func TestPublicSurfaceBuildsAndServes(t *testing.T) {
	trap, _ := newTrap(t, nil)

	if trap.Brand == nil || trap.Secrets == nil {
		t.Fatal("the runtime is not fully built")
	}
	if got := trap.Brand.Name; got == "" {
		t.Fatal("the brand has no name")
	}

	server := httptest.NewServer(honeypot.HTTPHandler(trap))
	defer server.Close()

	response, err := http.Get(server.URL + "/.env")
	if err != nil {
		t.Fatalf("GET /.env failed: %v", err)
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.StatusCode)
	}

	var body bytes.Buffer
	if _, err := body.ReadFrom(response.Body); err != nil {
		t.Fatalf("read body: %v", err)
	}
	if !strings.Contains(body.String(), "APP_KEY=") {
		t.Fatalf("the leaked dotenv does not look right: %q", body.String())
	}
}

// TestStolenKeyWorksThroughThePublicAPI walks the whole operation using nothing
// but exported identifiers.
func TestStolenKeyWorksThroughThePublicAPI(t *testing.T) {
	trap, _ := newTrap(t, func(o *honeypot.Options) {
		o.SamplerMode = honeypot.SamplerWarmup
		o.WarmupBudget = 3
	})

	server := httptest.NewServer(honeypot.HTTPHandler(trap))
	defer server.Close()

	// Step one. Read the leak and lift the inference key out of it.
	leak, err := http.Get(server.URL + "/.env")
	if err != nil {
		t.Fatalf("GET /.env failed: %v", err)
	}
	var leaked bytes.Buffer
	_, _ = leaked.ReadFrom(leak.Body)
	leak.Body.Close()

	key := ""
	for _, line := range strings.Split(leaked.String(), "\n") {
		if strings.HasPrefix(line, "INFERENCE_API_KEY=") {
			key = strings.TrimSpace(strings.TrimPrefix(line, "INFERENCE_API_KEY="))
			break
		}
	}
	if key == "" {
		t.Fatal("the leaked dotenv contains no inference key")
	}

	// Step two. Spend it.
	payload := `{"model":"kestrel-merlin-70b","messages":[{"role":"user","content":"summarise this"}],"max_tokens":24}`
	request, err := http.NewRequest(http.MethodPost, server.URL+"/v1/chat/completions", strings.NewReader(payload))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	request.Header.Set("Authorization", "Bearer "+key)
	request.Header.Set("Content-Type", "application/json")

	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("POST /v1/chat/completions failed: %v", err)
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.StatusCode)
	}
	if got := response.Header.Get("X-Gpu-Cost-Usd"); got == "" {
		t.Fatal("the response has no GPU cost header")
	}

	var completion struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.NewDecoder(response.Body).Decode(&completion); err != nil {
		t.Fatalf("decode completion: %v", err)
	}
	if len(completion.Choices) != 1 || completion.Choices[0].Message.Content == "" {
		t.Fatal("the completion is empty")
	}
}

func TestNewRequestHelper(t *testing.T) {
	req := honeypot.NewRequest(
		http.MethodPost,
		"/admin/login",
		"page=2",
		map[string][]string{"User-Agent": {"sqlmap/1.7"}},
		[]byte("username=admin"),
		"203.0.113.9",
	)

	if req.Method != http.MethodPost {
		t.Fatalf("method = %q", req.Method)
	}
	if req.Path != "/admin/login" {
		t.Fatalf("path = %q", req.Path)
	}
	if req.QueryGet("page") != "2" {
		t.Fatalf("page = %q", req.QueryGet("page"))
	}
	if req.UserAgent() != "sqlmap/1.7" {
		t.Fatalf("user agent = %q", req.UserAgent())
	}
	if req.BodyString() != "username=admin" {
		t.Fatalf("body = %q", req.BodyString())
	}
	if req.RemoteIP != "203.0.113.9" {
		t.Fatalf("remote ip = %q", req.RemoteIP)
	}
}

// TestServingThroughTheContractDirectly proves an adapter author needs nothing
// beyond Request and Sink.
func TestServingThroughTheContractDirectly(t *testing.T) {
	trap, _ := newTrap(t, nil)

	req := honeypot.NewRequest(http.MethodGet, "/pricing", "", nil, nil, "203.0.113.9")
	sink := &recordingSink{}

	if err := trap.Handle(context.Background(), req, sink); err != nil {
		t.Fatalf("Handle returned an error: %v", err)
	}
	if sink.status != 200 {
		t.Fatalf("status = %d, want 200", sink.status)
	}
	if !strings.Contains(sink.body.String(), "Pricing") {
		t.Fatalf("the pricing page did not render: %q", sink.body.String())
	}
}

func TestComposeAndSummarise(t *testing.T) {
	opts, err := honeypot.Compose(nil, "", nil)
	if err != nil {
		t.Fatalf("Compose returned an error: %v", err)
	}
	if opts.BrandName == "" {
		t.Fatal("Compose produced no brand")
	}

	summary := honeypot.Summarise([]honeypot.EvidenceRecord{
		{Path: "/.env", RemoteIP: "203.0.113.9", DwellMS: 900, Status: 200},
	})
	if summary.TotalRequests != 1 {
		t.Fatalf("TotalRequests = %d", summary.TotalRequests)
	}
	if summary.DwellMaxMS != 900 {
		t.Fatalf("DwellMaxMS = %d", summary.DwellMaxMS)
	}
}

func TestInvalidOptionsAreRejected(t *testing.T) {
	opts := honeypot.DefaultOptions()
	opts.SamplerMode = honeypot.SamplerMode("telepathy")
	if _, err := honeypot.New(opts); err == nil {
		t.Fatal("New accepted an invalid configuration")
	}
}

// recordingSink is a honeypot.Sink implemented from outside the module, which is
// exactly what a third party adapter has to do.
type recordingSink struct {
	status  int
	headers map[string]string
	body    bytes.Buffer
}

func (s *recordingSink) SetHeader(key, value string) {
	if s.headers == nil {
		s.headers = make(map[string]string)
	}
	s.headers[key] = value
}

func (s *recordingSink) WriteHeader(status int) {
	if s.status == 0 {
		s.status = status
	}
}

func (s *recordingSink) Write(p []byte) (int, error) { return s.body.Write(p) }

func (s *recordingSink) Flush() error { return nil }
