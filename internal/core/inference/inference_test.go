package inference_test

import (
	"context"
	"encoding/json"
	"math"
	"strings"
	"testing"

	"major666/internal/brand"
	"major666/internal/core/contract"
	"major666/internal/core/contract/contracttest"
	"major666/internal/core/inference"
	"major666/internal/core/options"
	"major666/internal/core/router"
	"major666/internal/sampler"
	"major666/internal/secrets"
	"major666/internal/tokenizer"
)

type harness struct {
	router *router.Router
	api    *inference.API
	set    *secrets.Set
	opts   options.Options
	key    string
}

func newHarness(t *testing.T, mutate func(*options.Options)) *harness {
	t.Helper()

	opts := options.DefaultOptions()
	if mutate != nil {
		mutate(&opts)
	}

	set, err := secrets.Generate(opts)
	if err != nil {
		t.Fatalf("secrets.Generate returned an error: %v", err)
	}
	tok, err := tokenizer.Default()
	if err != nil {
		t.Fatalf("tokenizer.Default returned an error: %v", err)
	}
	br := brand.New(opts)
	samp, err := sampler.New(tok, br, opts)
	if err != nil {
		t.Fatalf("sampler.New returned an error: %v", err)
	}

	api := inference.New(br, set, samp, tok, opts)
	r := router.New()
	api.Register(r)

	return &harness{
		router: r,
		api:    api,
		set:    set,
		opts:   opts,
		key:    set.MustGet(secrets.InferenceKey).Value,
	}
}

func (h *harness) do(t *testing.T, method, path, body, key string) *contracttest.MemorySink {
	t.Helper()
	headers := contract.NewHeaders()
	if key != "" {
		headers.Set("Authorization", "Bearer "+key)
	}
	req := &contract.Request{
		Method:   method,
		Path:     path,
		Headers:  headers,
		Body:     []byte(body),
		RemoteIP: "203.0.113.9",
	}
	sink := contracttest.NewMemorySink()
	if err := h.router.Handle(context.Background(), req, sink); err != nil {
		t.Fatalf("%s %s returned an error: %v", method, path, err)
	}
	return sink
}

func decodeJSON(t *testing.T, body string) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("the body is not valid JSON (%v): %s", err, body)
	}
	return out
}

func TestMissingKeyIsRejected(t *testing.T) {
	h := newHarness(t, nil)
	sink := h.do(t, "GET", "/v1/models", "", "")

	if sink.Status() != 401 {
		t.Fatalf("status = %d, want 401", sink.Status())
	}
	body := decodeJSON(t, sink.Body())
	errorBlock, ok := body["error"].(map[string]any)
	if !ok {
		t.Fatalf("no error object in %s", sink.Body())
	}
	if errorBlock["type"] != "invalid_request_error" {
		t.Fatalf("type = %v", errorBlock["type"])
	}
	if errorBlock["code"] != "missing_api_key" {
		t.Fatalf("code = %v", errorBlock["code"])
	}
	if errorBlock["message"] == "" {
		t.Fatal("the error has no message")
	}
}

func TestInvalidKeyIsRejected(t *testing.T) {
	h := newHarness(t, nil)
	sink := h.do(t, "GET", "/v1/models", "", "ksk_live_deadbeef_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")

	if sink.Status() != 401 {
		t.Fatalf("status = %d, want 401", sink.Status())
	}
	body := decodeJSON(t, sink.Body())
	errorBlock, _ := body["error"].(map[string]any)
	if errorBlock["code"] != "invalid_api_key" {
		t.Fatalf("code = %v", errorBlock["code"])
	}
}

func TestModelsListsTheCatalog(t *testing.T) {
	h := newHarness(t, nil)
	sink := h.do(t, "GET", "/v1/models", "", h.key)

	if sink.Status() != 200 {
		t.Fatalf("status = %d, want 200", sink.Status())
	}
	body := decodeJSON(t, sink.Body())
	if body["object"] != "list" {
		t.Fatalf("object = %v", body["object"])
	}
	data, ok := body["data"].([]any)
	if !ok || len(data) == 0 {
		t.Fatalf("data = %v", body["data"])
	}

	seen := map[string]bool{}
	for _, entry := range data {
		model, _ := entry.(map[string]any)
		id, _ := model["id"].(string)
		if id == "" {
			t.Fatal("a model entry has no id")
		}
		seen[id] = true
	}
	if !seen["kestrel-merlin-70b"] {
		t.Fatalf("the catalog is missing the flagship model: %v", seen)
	}
}

func TestChatCompletionShape(t *testing.T) {
	h := newHarness(t, func(o *options.Options) {
		o.SamplerMode = options.SamplerWarmup
		o.WarmupBudget = 5
	})

	reqBody := `{"model":"kestrel-merlin-70b","messages":[{"role":"user","content":"What is the context window?"}],"max_tokens":32}`
	sink := h.do(t, "POST", "/v1/chat/completions", reqBody, h.key)

	if sink.Status() != 200 {
		t.Fatalf("status = %d, want 200: %s", sink.Status(), sink.Body())
	}
	body := decodeJSON(t, sink.Body())

	if id, _ := body["id"].(string); !strings.HasPrefix(id, "chatcmpl-") {
		t.Fatalf("id = %v", body["id"])
	}
	if body["object"] != "chat.completion" {
		t.Fatalf("object = %v", body["object"])
	}
	if body["model"] != "kestrel-merlin-70b" {
		t.Fatalf("model = %v", body["model"])
	}
	if body["created"] == nil {
		t.Fatal("created is missing")
	}

	choices, ok := body["choices"].([]any)
	if !ok || len(choices) != 1 {
		t.Fatalf("choices = %v", body["choices"])
	}
	choice, _ := choices[0].(map[string]any)
	message, _ := choice["message"].(map[string]any)
	content, _ := message["content"].(string)
	if strings.TrimSpace(content) == "" {
		t.Fatal("the completion content is empty")
	}
	if message["role"] != "assistant" {
		t.Fatalf("role = %v", message["role"])
	}
	if choice["finish_reason"] != "stop" {
		t.Fatalf("finish_reason = %v", choice["finish_reason"])
	}

	usage, ok := body["usage"].(map[string]any)
	if !ok {
		t.Fatalf("usage = %v", body["usage"])
	}
	promptTokens, _ := usage["prompt_tokens"].(float64)
	completionTokens, _ := usage["completion_tokens"].(float64)
	if promptTokens <= 0 {
		t.Fatalf("prompt_tokens = %v", usage["prompt_tokens"])
	}
	if completionTokens <= 0 {
		t.Fatalf("completion_tokens = %v", usage["completion_tokens"])
	}
	if total, _ := usage["total_tokens"].(float64); total != promptTokens+completionTokens {
		t.Fatalf("total_tokens = %v, want %v", usage["total_tokens"], promptTokens+completionTokens)
	}
}

func TestUsageHeadersArePresent(t *testing.T) {
	h := newHarness(t, nil)

	reqBody := `{"model":"kestrel-merlin-70b","messages":[{"role":"user","content":"hello"}],"max_tokens":16}`
	sink := h.do(t, "POST", "/v1/chat/completions", reqBody, h.key)

	for _, header := range []string{"X-Tenant", "X-Gpu-Seconds", "X-Gpu-Cost-Usd", "X-Model-Pool"} {
		if got := sink.HeaderValue(header); got == "" {
			t.Fatalf("header %s is missing", header)
		}
	}
	if tenant := sink.HeaderValue("X-Tenant"); !strings.HasPrefix(tenant, "tnt_") {
		t.Fatalf("X-Tenant = %q", tenant)
	}
}

func TestChatCompletionStreams(t *testing.T) {
	h := newHarness(t, nil)

	reqBody := `{"model":"kestrel-merlin-70b","messages":[{"role":"user","content":"tell me about latency"}],"max_tokens":24,"stream":true}`
	sink := h.do(t, "POST", "/v1/chat/completions", reqBody, h.key)

	if sink.Status() != 200 {
		t.Fatalf("status = %d, want 200", sink.Status())
	}
	if got := sink.HeaderValue("Content-Type"); got != "text/event-stream" {
		t.Fatalf("Content-Type = %q", got)
	}
	body := sink.Body()
	if !strings.Contains(body, "data: ") {
		t.Fatalf("the stream has no data lines: %q", body)
	}
	if !strings.Contains(body, "chat.completion.chunk") {
		t.Fatalf("the stream has no chunk objects: %q", body)
	}
	if !strings.HasSuffix(body, "data: [DONE]\n\n") {
		t.Fatalf("the stream does not end with the DONE sentinel: %q", body)
	}
	if sink.Flushes() == 0 {
		t.Fatal("the stream never flushed")
	}

	for _, line := range strings.Split(body, "\n\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		payload, ok := strings.CutPrefix(line, "data: ")
		if !ok {
			t.Fatalf("unexpected SSE line: %q", line)
		}
		if payload == "[DONE]" {
			continue
		}
		decodeJSON(t, payload)
	}
}

func TestLegacyCompletionShape(t *testing.T) {
	h := newHarness(t, nil)

	sink := h.do(t, "POST", "/v1/completions", `{"model":"kestrel-swallow-8b","prompt":"Classify this ticket","max_tokens":16}`, h.key)
	if sink.Status() != 200 {
		t.Fatalf("status = %d, want 200: %s", sink.Status(), sink.Body())
	}
	body := decodeJSON(t, sink.Body())
	if body["object"] != "text_completion" {
		t.Fatalf("object = %v", body["object"])
	}
	choices, _ := body["choices"].([]any)
	if len(choices) != 1 {
		t.Fatalf("choices = %v", body["choices"])
	}
	choice, _ := choices[0].(map[string]any)
	if text, _ := choice["text"].(string); text == "" {
		t.Fatal("the completion text is empty")
	}
}

func TestEmbeddingsAreDeterministicAndNormalised(t *testing.T) {
	h := newHarness(t, func(o *options.Options) { o.EmbeddingDim = 256 })

	reqBody := `{"model":"kestrel-embed-1","input":"the quick brown fox"}`
	first := h.do(t, "POST", "/v1/embeddings", reqBody, h.key)
	second := h.do(t, "POST", "/v1/embeddings", reqBody, h.key)

	if first.Status() != 200 {
		t.Fatalf("status = %d, want 200: %s", first.Status(), first.Body())
	}
	if first.Body() != second.Body() {
		t.Fatal("the same input produced two different embeddings")
	}

	body := decodeJSON(t, first.Body())
	if body["object"] != "list" {
		t.Fatalf("object = %v", body["object"])
	}
	data, _ := body["data"].([]any)
	if len(data) != 1 {
		t.Fatalf("data has %d entries", len(data))
	}
	entry, _ := data[0].(map[string]any)
	raw, _ := entry["embedding"].([]any)
	if len(raw) != 256 {
		t.Fatalf("embedding has %d dimensions, want 256", len(raw))
	}

	var norm float64
	for _, value := range raw {
		component, _ := value.(float64)
		norm += component * component
	}
	if math.Abs(math.Sqrt(norm)-1) > 1e-9 {
		t.Fatalf("embedding norm = %v, want 1", math.Sqrt(norm))
	}

	other := h.do(t, "POST", "/v1/embeddings", `{"model":"kestrel-embed-1","input":"a different sentence"}`, h.key)
	if other.Body() == first.Body() {
		t.Fatal("two different inputs produced the same embedding")
	}
}

func TestEmbeddingsRejectAnEmptyInput(t *testing.T) {
	h := newHarness(t, nil)
	sink := h.do(t, "POST", "/v1/embeddings", `{"model":"kestrel-embed-1"}`, h.key)
	if sink.Status() != 400 {
		t.Fatalf("status = %d, want 400", sink.Status())
	}
	body := decodeJSON(t, sink.Body())
	errorBlock, _ := body["error"].(map[string]any)
	if errorBlock["code"] != "missing_input" {
		t.Fatalf("code = %v", errorBlock["code"])
	}
}

func TestUsageAccumulatesAcrossRequests(t *testing.T) {
	h := newHarness(t, nil)

	reqBody := `{"model":"kestrel-merlin-70b","messages":[{"role":"user","content":"hello there"}],"max_tokens":16}`
	for i := 0; i < 2; i++ {
		if sink := h.do(t, "POST", "/v1/chat/completions", reqBody, h.key); sink.Status() != 200 {
			t.Fatalf("request %d status = %d", i, sink.Status())
		}
	}

	sink := h.do(t, "GET", "/v1/usage", "", h.key)
	if sink.Status() != 200 {
		t.Fatalf("status = %d, want 200: %s", sink.Status(), sink.Body())
	}
	body := decodeJSON(t, sink.Body())

	requests, _ := body["requests"].(float64)
	if requests != 2 {
		t.Fatalf("requests = %v, want 2", body["requests"])
	}
	if cost, _ := body["cost_usd"].(float64); cost <= 0 {
		t.Fatalf("cost_usd = %v, want a positive running total", body["cost_usd"])
	}
	if gpu, _ := body["gpu_seconds"].(float64); gpu <= 0 {
		t.Fatalf("gpu_seconds = %v", body["gpu_seconds"])
	}
	if total, _ := body["total_tokens"].(float64); total <= 0 {
		t.Fatalf("total_tokens = %v", body["total_tokens"])
	}
	if body["tenant"] == "" || body["credential_id"] == "" {
		t.Fatalf("the usage block does not identify the key: %v", body)
	}
}

func TestUsageIsScopedPerCredential(t *testing.T) {
	h := newHarness(t, nil)

	reqBody := `{"model":"kestrel-merlin-70b","messages":[{"role":"user","content":"hello"}],"max_tokens":8}`
	if sink := h.do(t, "POST", "/v1/chat/completions", reqBody, h.key); sink.Status() != 200 {
		t.Fatalf("status = %d", sink.Status())
	}

	otherKey := h.set.MustGet(secrets.StripeLiveKey).Value
	sink := h.do(t, "GET", "/v1/usage", "", otherKey)
	if sink.Status() != 200 {
		t.Fatalf("status = %d, want 200", sink.Status())
	}
	body := decodeJSON(t, sink.Body())
	if requests, _ := body["requests"].(float64); requests != 0 {
		t.Fatalf("a fresh key reports %v requests", body["requests"])
	}
}

func TestUnknownModelIsReported(t *testing.T) {
	h := newHarness(t, nil)

	sink := h.do(t, "POST", "/v1/chat/completions", `{"model":"gpt-9-turbo","messages":[{"role":"user","content":"hi"}]}`, h.key)
	if sink.Status() != 404 {
		t.Fatalf("status = %d, want 404", sink.Status())
	}
	body := decodeJSON(t, sink.Body())
	errorBlock, _ := body["error"].(map[string]any)
	if errorBlock["code"] != "model_not_found" {
		t.Fatalf("code = %v", errorBlock["code"])
	}
}

func TestMalformedJSONIsReported(t *testing.T) {
	h := newHarness(t, nil)
	sink := h.do(t, "POST", "/v1/chat/completions", "{not json", h.key)
	if sink.Status() != 400 {
		t.Fatalf("status = %d, want 400", sink.Status())
	}
	body := decodeJSON(t, sink.Body())
	errorBlock, _ := body["error"].(map[string]any)
	if errorBlock["code"] != "invalid_json" {
		t.Fatalf("code = %v", errorBlock["code"])
	}
}

// TestStolenKeyDegradesAfterWarmup walks the whole story end to end. The first
// calls look like a real provider, then the product falls apart.
func TestStolenKeyDegradesAfterWarmup(t *testing.T) {
	h := newHarness(t, func(o *options.Options) {
		o.SamplerMode = options.SamplerWarmup
		o.WarmupBudget = 2
		o.GibberishRatio = 1
	})

	reqBody := `{"model":"kestrel-merlin-70b","messages":[{"role":"user","content":"summarise this repo"}],"max_tokens":24}`

	for i := 0; i < 2; i++ {
		sink := h.do(t, "POST", "/v1/chat/completions", reqBody, h.key)
		if sink.Status() != 200 {
			t.Fatalf("warmup request %d status = %d", i, sink.Status())
		}
		body := decodeJSON(t, sink.Body())
		choices, _ := body["choices"].([]any)
		choice, _ := choices[0].(map[string]any)
		message, _ := choice["message"].(map[string]any)
		content, _ := message["content"].(string)
		if len(content) < 40 {
			t.Fatalf("warmup answer %d is too short to be convincing: %q", i, content)
		}
	}

	degraded := h.do(t, "POST", "/v1/chat/completions", reqBody, h.key)
	if degraded.Status() != 200 {
		t.Fatalf("status = %d", degraded.Status())
	}
	body := decodeJSON(t, degraded.Body())
	choices, _ := body["choices"].([]any)
	choice, _ := choices[0].(map[string]any)
	message, _ := choice["message"].(map[string]any)
	content, _ := message["content"].(string)
	if content == "" {
		t.Fatal("the degraded response is empty")
	}
}
