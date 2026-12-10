package contract_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"major666/internal/core/contract"
	"major666/internal/core/contract/contracttest"
)

func TestHeadersAreCaseInsensitive(t *testing.T) {
	headers := contract.NewHeaders()
	headers.Set("Content-Type", "text/plain")

	if got := headers.Get("content-type"); got != "text/plain" {
		t.Fatalf("Get with different case = %q, want text/plain", got)
	}

	headers.Set("CONTENT-TYPE", "application/json")
	if got := headers.Get("Content-Type"); got != "application/json" {
		t.Fatalf("Set should replace regardless of case, got %q", got)
	}
	if len(headers) != 1 {
		t.Fatalf("Set created a duplicate key, map has %d entries", len(headers))
	}

	headers.Add("X-Trace", "a")
	headers.Add("x-trace", "b")
	if got := headers.Values("X-TRACE"); len(got) != 2 {
		t.Fatalf("Values = %v, want two entries", got)
	}

	clone := headers.Clone()
	clone.Set("X-Trace", "c")
	if got := headers.Get("X-Trace"); got != "a" {
		t.Fatalf("Clone shares storage with the original, got %q", got)
	}

	headers.Del("x-trace")
	if got := headers.Get("X-Trace"); got != "" {
		t.Fatalf("Del left a value behind: %q", got)
	}
}

func TestRequestQueryAndFormValues(t *testing.T) {
	req := &contract.Request{
		Method:   "POST",
		Path:     "/api/v1/customers",
		RawQuery: "page=2&q=acme",
		Body:     []byte("username=admin&password=%27%20OR%201%3D1--"),
		Headers:  contract.NewHeaders(),
	}

	if got := req.QueryGet("page"); got != "2" {
		t.Fatalf("QueryGet(page) = %q, want 2", got)
	}
	if got := req.FormValue("username"); got != "admin" {
		t.Fatalf("FormValue(username) = %q, want admin", got)
	}
	if got := req.FormValue("password"); got != "' OR 1=1--" {
		t.Fatalf("FormValue(password) = %q, want the decoded injection", got)
	}
	if got := req.FormValue("q"); got != "acme" {
		t.Fatalf("FormValue should fall back to the query string, got %q", got)
	}
}

func TestRequestMalformedQueryDoesNotPanic(t *testing.T) {
	req := &contract.Request{RawQuery: "%%%", Headers: contract.NewHeaders()}
	if got := req.QueryGet("page"); got != "" {
		t.Fatalf("malformed query returned %q, want empty", got)
	}
}

func TestRequestCookie(t *testing.T) {
	headers := contract.NewHeaders()
	headers.Set("Cookie", "sid=abc123; theme=dark")
	req := &contract.Request{Headers: headers}

	value, ok := req.Cookie("sid")
	if !ok || value != "abc123" {
		t.Fatalf("Cookie(sid) = %q, %v, want abc123, true", value, ok)
	}
	if _, ok := req.Cookie("missing"); ok {
		t.Fatal("Cookie(missing) reported a hit")
	}
}

func TestRequestJSON(t *testing.T) {
	req := &contract.Request{Body: []byte(`{"model":"kestrel-merlin-70b","stream":true}`)}
	var payload struct {
		Model  string `json:"model"`
		Stream bool   `json:"stream"`
	}
	if err := req.JSON(&payload); err != nil {
		t.Fatalf("JSON returned an error: %v", err)
	}
	if payload.Model != "kestrel-merlin-70b" || !payload.Stream {
		t.Fatalf("JSON decoded %+v", payload)
	}

	if err := (&contract.Request{}).JSON(&payload); err == nil {
		t.Fatal("JSON on an empty body should fail")
	}
}

func TestResponseWriteTo(t *testing.T) {
	resp := contract.Text(418, "short and stout")
	sink := contracttest.NewMemorySink()

	if err := resp.WriteTo(sink); err != nil {
		t.Fatalf("WriteTo returned an error: %v", err)
	}
	if sink.Status() != 418 {
		t.Fatalf("status = %d, want 418", sink.Status())
	}
	if got := sink.Body(); got != "short and stout" {
		t.Fatalf("body = %q", got)
	}
	if got := sink.HeaderValue("Content-Type"); !strings.HasPrefix(got, "text/plain") {
		t.Fatalf("Content-Type = %q, want text/plain", got)
	}
}

func TestJSONResponse(t *testing.T) {
	resp, err := contract.JSON(200, map[string]string{"object": "list"})
	if err != nil {
		t.Fatalf("JSON returned an error: %v", err)
	}
	sink := contracttest.NewMemorySink()
	if err := resp.WriteTo(sink); err != nil {
		t.Fatalf("WriteTo returned an error: %v", err)
	}
	if got := sink.Body(); got != `{"object":"list"}` {
		t.Fatalf("body = %q", got)
	}
	if got := sink.HeaderValue("Content-Type"); !strings.HasPrefix(got, "application/json") {
		t.Fatalf("Content-Type = %q", got)
	}
}

func TestResponseWriteToPropagatesClosedClient(t *testing.T) {
	resp := contract.Text(200, strings.Repeat("x", 128))
	sink := contracttest.NewMemorySink()
	sink.SetWriteError(contract.ErrClosed)

	err := resp.WriteTo(sink)
	if !errors.Is(err, contract.ErrClosed) {
		t.Fatalf("WriteTo error = %v, want ErrClosed", err)
	}
}

func TestErrorStatus(t *testing.T) {
	if got := contract.StatusOf(contract.Errorf(401, "no key")); got != 401 {
		t.Fatalf("StatusOf = %d, want 401", got)
	}
	if got := contract.StatusOf(errors.New("boom")); got != 500 {
		t.Fatalf("StatusOf plain error = %d, want 500", got)
	}
	wrapped := &contract.Error{Status: 403, Err: errors.New("nope")}
	if got := contract.StatusOf(wrapped); got != 403 {
		t.Fatalf("StatusOf wrapped = %d, want 403", got)
	}
	if got := wrapped.Error(); got != "nope" {
		t.Fatalf("Error() = %q, want the wrapped message", got)
	}
}

func TestHandlerFuncAdapter(t *testing.T) {
	var called bool
	var handler contract.Handler = contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
		called = true
		sink.WriteHeader(204)
		return nil
	})

	sink := contracttest.NewMemorySink()
	if err := handler.Handle(context.Background(), &contract.Request{}, sink); err != nil {
		t.Fatalf("Handle returned an error: %v", err)
	}
	if !called {
		t.Fatal("handler was never called")
	}
	if sink.Status() != 204 {
		t.Fatalf("status = %d, want 204", sink.Status())
	}
}

func TestMemorySinkIgnoresRepeatedWriteHeader(t *testing.T) {
	sink := contracttest.NewMemorySink()
	sink.WriteHeader(200)
	sink.WriteHeader(500)
	if got := sink.Status(); got != 200 {
		t.Fatalf("status = %d, want the first write to win", got)
	}
}

func TestRequestReceivedAtZeroValueIsUsable(t *testing.T) {
	req := &contract.Request{Headers: contract.NewHeaders(), ReceivedAt: time.Time{}}
	if got := req.UserAgent(); got != "" {
		t.Fatalf("UserAgent on a bare request = %q", got)
	}
	if got := req.BodyString(); got != "" {
		t.Fatalf("BodyString on a bare request = %q", got)
	}
}
