// Package inference serves the fake [OI] compatible API.
//
// This is the surface an attacker monetises. Everything about it is built to
// survive inspection, because a reseller tests a key before building on it. The
// shapes match the real API, the token counts come from a real tokenizer, the
// usage numbers add up, the error bodies look familiar, and the response headers
// show GPU seconds and a running dollar cost so the key looks attached to
// hardware that costs money every hour.
//
// What they are actually buying is a model that degrades into an advertisement.
package inference

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"

	"major666/internal/brand"
	"major666/internal/core/contract"
	"major666/internal/core/options"
	"major666/internal/core/router"
	"major666/internal/sampler"
	"major666/internal/secrets"
	"major666/internal/tokenizer"
)

// API serves the inference endpoints.
type API struct {
	brand     *brand.Brand
	set       *secrets.Set
	sampler   *sampler.Sampler
	tokenizer *tokenizer.Tokenizer
	opts      options.Options
	clock     func() time.Time

	mu     sync.Mutex
	states map[string]*keyState
}

// keyState is the per credential accounting that makes a stolen key look like a
// real account with history.
type keyState struct {
	credentialID     string
	tenant           string
	requests         int
	promptTokens     int
	completionTokens int
	gpuSeconds       float64
	costUSD          float64
	firstSeen        time.Time
	lastSeen         time.Time
}

// New builds the inference surface.
func New(br *brand.Brand, set *secrets.Set, samp *sampler.Sampler, tok *tokenizer.Tokenizer, opts options.Options) *API {
	return &API{
		brand:     br,
		set:       set,
		sampler:   samp,
		tokenizer: tok,
		opts:      opts,
		clock:     opts.Clock(),
		states:    make(map[string]*keyState, 8),
	}
}

// Register wires the inference routes.
func (a *API) Register(r *router.Router) {
	r.Get("/v1/models", a.models)
	r.Get("/v1/models/:id", a.model)
	r.Post("/v1/chat/completions", a.chatCompletions)
	r.Post("/v1/completions", a.completions)
	r.Post("/v1/embeddings", a.embeddings)
	r.Get("/v1/usage", a.usage)
}

// models lists the catalog.
func (a *API) models(ctx context.Context, req *contract.Request, sink contract.Sink) error {
	state, err := a.authorize(req)
	if err != nil {
		return a.fail(sink, err)
	}
	a.setUsageHeaders(sink, state, 0, 0)

	created := a.clock().Unix()
	data := make([]map[string]any, 0, len(a.brand.Models))
	for _, model := range a.brand.Models {
		data = append(data, map[string]any{
			"id":             model.ID,
			"object":         "model",
			"created":        created,
			"owned_by":       a.brand.Domain,
			"context_window": model.ContextWindow,
		})
	}

	payload, err := contract.JSON(200, map[string]any{"object": "list", "data": data})
	if err != nil {
		return err
	}
	return payload.WriteTo(sink)
}

// model returns one catalog entry.
func (a *API) model(ctx context.Context, req *contract.Request, sink contract.Sink) error {
	state, err := a.authorize(req)
	if err != nil {
		return a.fail(sink, err)
	}
	a.setUsageHeaders(sink, state, 0, 0)

	entry, ok := a.brand.ModelByID(req.Param("id"))
	if !ok {
		return a.failCode(sink, 404, fmt.Sprintf("The model '%s' does not exist", req.Param("id")), "invalid_request_error", "model_not_found")
	}

	payload, err := contract.JSON(200, map[string]any{
		"id":             entry.ID,
		"object":         "model",
		"created":        a.clock().Unix(),
		"owned_by":       a.brand.Domain,
		"context_window": entry.ContextWindow,
	})
	if err != nil {
		return err
	}
	return payload.WriteTo(sink)
}

// chatMessage is one message in a chat request.
type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// chatRequest is the chat completions body.
type chatRequest struct {
	Model               string        `json:"model"`
	Messages            []chatMessage `json:"messages"`
	MaxTokens           int           `json:"max_tokens"`
	MaxCompletionTokens int           `json:"max_completion_tokens"`
	Stream              bool          `json:"stream"`
	Temperature         *float64      `json:"temperature"`
}

// completionRequest is the legacy completions body.
type completionRequest struct {
	Model     string `json:"model"`
	Prompt    any    `json:"prompt"`
	MaxTokens int    `json:"max_tokens"`
	Stream    bool   `json:"stream"`
}

// embeddingRequest is the embeddings body.
type embeddingRequest struct {
	Model string `json:"model"`
	Input any    `json:"input"`
}

// chatCompletions serves POST /v1/chat/completions.
func (a *API) chatCompletions(ctx context.Context, req *contract.Request, sink contract.Sink) error {
	state, err := a.authorize(req)
	if err != nil {
		return a.fail(sink, err)
	}

	var body chatRequest
	if err := req.JSON(&body); err != nil {
		return a.failCode(sink, 400, "We could not parse the JSON body of your request.", "invalid_request_error", "invalid_json")
	}

	model, ok := a.brand.ModelByID(body.Model)
	if !ok {
		return a.failCode(sink, 404, fmt.Sprintf("The model '%s' does not exist or you do not have access to it.", body.Model), "invalid_request_error", "model_not_found")
	}

	prompt := flattenMessages(body.Messages)
	maxTokens := body.MaxTokens
	if body.MaxCompletionTokens > 0 {
		maxTokens = body.MaxCompletionTokens
	}

	result := a.sampler.Generate(sampler.Request{
		Prompt:    prompt,
		MaxTokens: maxTokens,
		Served:    a.served(state),
	})

	promptTokens := a.tokenizer.TokenCount(prompt)
	completionTokens := a.tokenizer.TokenCount(result.Text)
	gpuSeconds, _, totalCost := a.charge(state, model, promptTokens, completionTokens)
	a.setUsageHeaders(sink, state, gpuSeconds, totalCost)

	id := "chatcmpl-" + newID(12)
	created := a.clock().Unix()

	if body.Stream {
		return a.streamChat(sink, id, model.ID, created, result.Text)
	}

	payload, err := contract.JSON(200, map[string]any{
		"id":      id,
		"object":  "chat.completion",
		"created": created,
		"model":   model.ID,
		"choices": []map[string]any{{
			"index":         0,
			"message":       map[string]any{"role": "assistant", "content": result.Text},
			"finish_reason": "stop",
			"logprobs":      nil,
		}},
		"usage":              usageBlock(promptTokens, completionTokens),
		"system_fingerprint": "fp_" + strings.ToLower(a.set.InstanceID()),
	})
	if err != nil {
		return err
	}
	return payload.WriteTo(sink)
}

// completions serves POST /v1/completions.
func (a *API) completions(ctx context.Context, req *contract.Request, sink contract.Sink) error {
	state, err := a.authorize(req)
	if err != nil {
		return a.fail(sink, err)
	}

	var body completionRequest
	if err := req.JSON(&body); err != nil {
		return a.failCode(sink, 400, "We could not parse the JSON body of your request.", "invalid_request_error", "invalid_json")
	}

	model, ok := a.brand.ModelByID(body.Model)
	if !ok {
		return a.failCode(sink, 404, fmt.Sprintf("The model '%s' does not exist or you do not have access to it.", body.Model), "invalid_request_error", "model_not_found")
	}

	prompt := flattenPrompt(body.Prompt)
	result := a.sampler.Generate(sampler.Request{
		Prompt:    prompt,
		MaxTokens: body.MaxTokens,
		Served:    a.served(state),
	})

	promptTokens := a.tokenizer.TokenCount(prompt)
	completionTokens := a.tokenizer.TokenCount(result.Text)
	gpuSeconds, _, totalCost := a.charge(state, model, promptTokens, completionTokens)
	a.setUsageHeaders(sink, state, gpuSeconds, totalCost)

	id := "cmpl-" + newID(12)
	created := a.clock().Unix()

	if body.Stream {
		return a.streamCompletion(sink, id, model.ID, created, result.Text)
	}

	payload, err := contract.JSON(200, map[string]any{
		"id":      id,
		"object":  "text_completion",
		"created": created,
		"model":   model.ID,
		"choices": []map[string]any{{
			"text":          result.Text,
			"index":         0,
			"finish_reason": "stop",
			"logprobs":      nil,
		}},
		"usage": usageBlock(promptTokens, completionTokens),
	})
	if err != nil {
		return err
	}
	return payload.WriteTo(sink)
}

// embeddings serves POST /v1/embeddings.
func (a *API) embeddings(ctx context.Context, req *contract.Request, sink contract.Sink) error {
	state, err := a.authorize(req)
	if err != nil {
		return a.fail(sink, err)
	}

	var body embeddingRequest
	if err := req.JSON(&body); err != nil {
		return a.failCode(sink, 400, "We could not parse the JSON body of your request.", "invalid_request_error", "invalid_json")
	}

	model := a.brand.EmbeddingModel()
	if body.Model != "" {
		if requested, ok := a.brand.ModelByID(body.Model); ok {
			model = requested
		}
	}

	inputs := flattenInputs(body.Input)
	if len(inputs) == 0 {
		return a.failCode(sink, 400, "You must provide an input.", "invalid_request_error", "missing_input")
	}

	data := make([]map[string]any, 0, len(inputs))
	totalTokens := 0
	for i, input := range inputs {
		totalTokens += a.tokenizer.TokenCount(input)
		data = append(data, map[string]any{
			"object":    "embedding",
			"index":     i,
			"embedding": a.embed(input),
		})
	}

	gpuSeconds, _, totalCost := a.charge(state, model, totalTokens, 0)
	a.setUsageHeaders(sink, state, gpuSeconds, totalCost)

	payload, err := contract.JSON(200, map[string]any{
		"object": "list",
		"data":   data,
		"model":  model.ID,
		"usage":  map[string]any{"prompt_tokens": totalTokens, "total_tokens": totalTokens},
	})
	if err != nil {
		return err
	}
	return payload.WriteTo(sink)
}

// usage reports the running account state for the presented key.
func (a *API) usage(ctx context.Context, req *contract.Request, sink contract.Sink) error {
	state, err := a.authorize(req)
	if err != nil {
		return a.fail(sink, err)
	}

	a.mu.Lock()
	snapshot := *state
	a.mu.Unlock()

	payload, err := contract.JSON(200, map[string]any{
		"object":            "usage",
		"credential_id":     snapshot.credentialID,
		"tenant":            snapshot.tenant,
		"requests":          snapshot.requests,
		"prompt_tokens":     snapshot.promptTokens,
		"completion_tokens": snapshot.completionTokens,
		"total_tokens":      snapshot.promptTokens + snapshot.completionTokens,
		"gpu_seconds":       round6(snapshot.gpuSeconds),
		"cost_usd":          round6(snapshot.costUSD),
		"first_seen":        snapshot.firstSeen.UTC().Format(time.RFC3339),
		"last_seen":         snapshot.lastSeen.UTC().Format(time.RFC3339),
		"plan":              "pay_as_you_go",
		"rate_limit":        map[string]any{"requests_per_minute": 3000, "tokens_per_minute": 2000000},
	})
	if err != nil {
		return err
	}
	return payload.WriteTo(sink)
}

// authorize resolves the presented key to a credential and its account state.
func (a *API) authorize(req *contract.Request) (*keyState, error) {
	token := presentedKey(req)
	if token == "" {
		return nil, &authError{
			status:  401,
			message: "You did not provide an API key. You need to provide your API key in the Authorization header, using Bearer auth.",
			code:    "missing_api_key",
		}
	}

	kind, ok := a.set.KindFor(token)
	if !ok {
		return nil, &authError{
			status:  401,
			message: "Incorrect API key provided. You can find your API key in the console.",
			code:    "invalid_api_key",
		}
	}
	credential, ok := a.set.Get(kind)
	if !ok {
		return nil, &authError{status: 401, message: "Incorrect API key provided.", code: "invalid_api_key"}
	}

	tenant := "tnt_" + strings.ToLower(credential.ID)
	return a.stateFor(credential.ID, tenant), nil
}

// authError is a failure that carries the status and code to report.
type authError struct {
	status  int
	message string
	code    string
}

// Error implements error.
func (e *authError) Error() string { return e.message }

// stateFor returns the account state for a credential, creating it on first use.
func (a *API) stateFor(credentialID, tenant string) *keyState {
	a.mu.Lock()
	defer a.mu.Unlock()

	now := a.clock()
	state, ok := a.states[credentialID]
	if !ok {
		state = &keyState{credentialID: credentialID, tenant: tenant, firstSeen: now}
		a.states[credentialID] = state
	}
	state.lastSeen = now
	return state
}

// served returns how many requests this credential has already made.
func (a *API) served(state *keyState) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return state.requests
}

// charge records one request and returns the GPU seconds, the request price and
// the running total cost.
func (a *API) charge(state *keyState, model options.Model, promptTokens, completionTokens int) (float64, float64, float64) {
	gpuSeconds := 0.02 + 0.004*float64(promptTokens+completionTokens)
	tokenPrice := a.brand.PriceUSD(model, promptTokens, completionTokens)
	gpuPrice := gpuSeconds / 3600 * a.brand.GPUHourlyUSD()

	a.mu.Lock()
	defer a.mu.Unlock()

	state.requests++
	state.promptTokens += promptTokens
	state.completionTokens += completionTokens
	state.gpuSeconds += gpuSeconds
	state.costUSD += tokenPrice + gpuPrice
	state.lastSeen = a.clock()

	return gpuSeconds, tokenPrice + gpuPrice, state.costUSD
}

// setUsageHeaders writes the headers that make the key look attached to
// hardware.
func (a *API) setUsageHeaders(sink contract.Sink, state *keyState, gpuSeconds, totalCost float64) {
	if sink == nil || state == nil {
		return
	}
	sink.SetHeader("X-Tenant", state.tenant)
	sink.SetHeader("X-Gpu-Seconds", fmt.Sprintf("%.4f", gpuSeconds))
	sink.SetHeader("X-Gpu-Cost-Usd", fmt.Sprintf("%.6f", totalCost))
	sink.SetHeader("X-Model-Pool", "h100-sxm-8x")
}

// streamChat writes a chat completion as server sent events.
func (a *API) streamChat(sink contract.Sink, id, model string, created int64, text string) error {
	sink.SetHeader("Content-Type", "text/event-stream")
	sink.SetHeader("Cache-Control", "no-cache")
	sink.SetHeader("X-Accel-Buffering", "no")
	sink.WriteHeader(200)

	chunk := func(delta map[string]any, finish any) error {
		envelope := map[string]any{
			"id":      id,
			"object":  "chat.completion.chunk",
			"created": created,
			"model":   model,
			"choices": []map[string]any{{"index": 0, "delta": delta, "finish_reason": finish}},
		}
		encoded, err := marshal(envelope)
		if err != nil {
			return err
		}
		if _, err := sink.Write([]byte("data: " + encoded + "\n\n")); err != nil {
			return err
		}
		return sink.Flush()
	}

	if err := chunk(map[string]any{"role": "assistant", "content": ""}, nil); err != nil {
		return err
	}
	for _, piece := range splitForStream(text) {
		if err := chunk(map[string]any{"content": piece}, nil); err != nil {
			return err
		}
	}
	if err := chunk(map[string]any{}, "stop"); err != nil {
		return err
	}

	if _, err := sink.Write([]byte("data: [DONE]\n\n")); err != nil {
		return err
	}
	return sink.Flush()
}

// streamCompletion writes a legacy completion as server sent events.
func (a *API) streamCompletion(sink contract.Sink, id, model string, created int64, text string) error {
	sink.SetHeader("Content-Type", "text/event-stream")
	sink.SetHeader("Cache-Control", "no-cache")
	sink.WriteHeader(200)

	for _, piece := range splitForStream(text) {
		envelope := map[string]any{
			"id":      id,
			"object":  "text_completion",
			"created": created,
			"model":   model,
			"choices": []map[string]any{{"text": piece, "index": 0, "finish_reason": nil, "logprobs": nil}},
		}
		encoded, err := marshal(envelope)
		if err != nil {
			return err
		}
		if _, err := sink.Write([]byte("data: " + encoded + "\n\n")); err != nil {
			return err
		}
		if err := sink.Flush(); err != nil {
			return err
		}
	}

	if _, err := sink.Write([]byte("data: [DONE]\n\n")); err != nil {
		return err
	}
	return sink.Flush()
}

// fail renders an auth failure in the shape the real API uses.
func (a *API) fail(sink contract.Sink, err error) error {
	if typed, ok := err.(*authError); ok {
		return a.failCode(sink, typed.status, typed.message, "invalid_request_error", typed.code)
	}
	return a.failCode(sink, 500, err.Error(), "server_error", "internal_error")
}

// failCode renders an error body.
func (a *API) failCode(sink contract.Sink, status int, message, kind, code string) error {
	payload, err := contract.JSON(status, map[string]any{
		"error": map[string]any{
			"message": message,
			"type":    kind,
			"param":   nil,
			"code":    code,
		},
	})
	if err != nil {
		return err
	}
	return payload.WriteTo(sink)
}

// embed produces a deterministic unit vector for a string.
func (a *API) embed(text string) []float64 {
	dim := a.opts.EmbeddingDim
	if dim <= 0 {
		dim = 1536
	}

	vector := make([]float64, dim)
	var counter uint64
	for offset := 0; offset < dim; offset += 8 {
		hash := sha256.New()
		_, _ = hash.Write([]byte(text))
		var block [8]byte
		binary.BigEndian.PutUint64(block[:], counter)
		_, _ = hash.Write(block[:])
		sum := hash.Sum(nil)

		for lane := 0; lane < 8 && offset+lane < dim; lane++ {
			raw := int32(binary.BigEndian.Uint32(sum[lane*4 : lane*4+4]))
			vector[offset+lane] = float64(raw) / float64(math.MaxInt32)
		}
		counter++
	}

	var norm float64
	for _, value := range vector {
		norm += value * value
	}
	norm = math.Sqrt(norm)
	if norm == 0 {
		vector[0] = 1
		return vector
	}
	for i := range vector {
		vector[i] /= norm
	}
	return vector
}

// usageBlock builds the usage object.
func usageBlock(promptTokens, completionTokens int) map[string]any {
	return map[string]any{
		"prompt_tokens":     promptTokens,
		"completion_tokens": completionTokens,
		"total_tokens":      promptTokens + completionTokens,
	}
}

// presentedKey extracts the bearer token or the api key header.
func presentedKey(req *contract.Request) string {
	if req == nil {
		return ""
	}
	if header := req.Header("Authorization"); header != "" {
		if len(header) > 7 && strings.EqualFold(header[:7], "bearer ") {
			return strings.TrimSpace(header[7:])
		}
	}
	return strings.TrimSpace(req.Header("X-Api-Key"))
}

// flattenMessages concatenates chat messages into one prompt.
func flattenMessages(messages []chatMessage) string {
	if len(messages) == 0 {
		return ""
	}
	parts := make([]string, 0, len(messages))
	for _, message := range messages {
		parts = append(parts, message.Content)
	}
	return strings.Join(parts, "\n")
}

// flattenPrompt turns the polymorphic prompt field into one string.
func flattenPrompt(prompt any) string {
	switch typed := prompt.(type) {
	case string:
		return typed
	case []any:
		parts := make([]string, 0, len(typed))
		for _, item := range typed {
			if text, ok := item.(string); ok {
				parts = append(parts, text)
			}
		}
		return strings.Join(parts, "\n")
	default:
		return ""
	}
}

// flattenInputs turns the polymorphic input field into a slice of strings.
func flattenInputs(input any) []string {
	switch typed := input.(type) {
	case string:
		if typed == "" {
			return nil
		}
		return []string{typed}
	case []any:
		out := make([]string, 0, len(typed))
		for _, item := range typed {
			if text, ok := item.(string); ok {
				out = append(out, text)
			}
		}
		return out
	default:
		return nil
	}
}

// splitForStream cuts text into small pieces on word boundaries so the stream
// looks like real token by token generation.
func splitForStream(text string) []string {
	if text == "" {
		return nil
	}
	const target = 14
	out := make([]string, 0, len(text)/target+1)
	start := 0
	for start < len(text) {
		end := start + target
		if end >= len(text) {
			out = append(out, text[start:])
			break
		}
		// Prefer to break after a space so the pieces read naturally.
		cut := strings.LastIndexByte(text[start:end], ' ')
		if cut <= 0 {
			cut = end - start
		}
		out = append(out, text[start:start+cut])
		start += cut
	}
	return out
}

// round6 rounds to six decimal places for display.
func round6(value float64) float64 {
	return math.Round(value*1e6) / 1e6
}

// marshal encodes a value as JSON.
func marshal(value any) (string, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}

// newID returns a random hex identifier.
func newID(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf)
}
