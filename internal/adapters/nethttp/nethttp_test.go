package nethttp_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"major666/internal/adapters/nethttp"
	"major666/internal/core/contract"
)

func TestAdapterMapsTheRequest(t *testing.T) {
	var captured *contract.Request

	adapter := nethttp.New(contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
		captured = req
		sink.SetHeader("X-Test", "yes")
		sink.WriteHeader(201)
		if _, err := sink.Write([]byte("hello")); err != nil {
			return err
		}
		return sink.Flush()
	}))

	body := strings.NewReader("payload")
	request := httptest.NewRequest("POST", "/api/v1/customers?q=acme&page=2", body)
	request.Header.Set("X-Custom", "value")
	request.Header.Set("Authorization", "Bearer ksk_live_test")
	request.RemoteAddr = "203.0.113.9:54321"

	recorder := httptest.NewRecorder()
	adapter.ServeHTTP(recorder, request)

	if captured == nil {
		t.Fatal("the handler was never called")
	}
	if captured.Method != "POST" {
		t.Fatalf("Method = %q", captured.Method)
	}
	if captured.Path != "/api/v1/customers" {
		t.Fatalf("Path = %q", captured.Path)
	}
	if captured.RawQuery != "q=acme&page=2" {
		t.Fatalf("RawQuery = %q", captured.RawQuery)
	}
	if got := captured.Header("X-Custom"); got != "value" {
		t.Fatalf("header X-Custom = %q", got)
	}
	if got := captured.Header("Authorization"); got != "Bearer ksk_live_test" {
		t.Fatalf("Authorization = %q", got)
	}
	if got := captured.BodyString(); got != "payload" {
		t.Fatalf("body = %q", got)
	}
	if captured.RemoteIP != "203.0.113.9" {
		t.Fatalf("RemoteIP = %q, want the address without the port", captured.RemoteIP)
	}
	if captured.ReceivedAt.IsZero() {
		t.Fatal("ReceivedAt was not set")
	}

	if recorder.Code != 201 {
		t.Fatalf("status = %d, want 201", recorder.Code)
	}
	if got := recorder.Body.String(); got != "hello" {
		t.Fatalf("body = %q", got)
	}
	if got := recorder.Header().Get("X-Test"); got != "yes" {
		t.Fatalf("response header X-Test = %q", got)
	}
}

func TestAdapterQueryHelpers(t *testing.T) {
	var page string
	var form string

	adapter := nethttp.New(contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
		page = req.QueryGet("page")
		form = req.FormValue("username")
		return nil
	}))

	request := httptest.NewRequest("POST", "/admin/login?page=3", strings.NewReader("username=admin"))
	adapter.ServeHTTP(httptest.NewRecorder(), request)

	if page != "3" {
		t.Fatalf("page = %q", page)
	}
	if form != "admin" {
		t.Fatalf("username = %q", form)
	}
}

func TestAdapterRendersHandlerErrors(t *testing.T) {
	adapter := nethttp.New(contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
		return contract.Errorf(418, "teapot")
	}))

	recorder := httptest.NewRecorder()
	adapter.ServeHTTP(recorder, httptest.NewRequest("GET", "/", nil))

	if recorder.Code != 418 {
		t.Fatalf("status = %d, want 418", recorder.Code)
	}
	if recorder.Body.Len() == 0 {
		t.Fatal("no error body was written")
	}
}

func TestAdapterIgnoresClosedClients(t *testing.T) {
	adapter := nethttp.New(contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
		return contract.ErrClosed
	}))

	recorder := httptest.NewRecorder()
	adapter.ServeHTTP(recorder, httptest.NewRequest("GET", "/", nil))

	if recorder.Code != 200 {
		t.Fatalf("status = %d, want the default 200 with no body", recorder.Code)
	}
	if recorder.Body.Len() != 0 {
		t.Fatalf("body = %q, want empty", recorder.Body.String())
	}
}

func TestAdapterDoesNotOverwriteACommittedResponse(t *testing.T) {
	adapter := nethttp.New(contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
		sink.WriteHeader(200)
		_, _ = sink.Write([]byte("partial"))
		return errors.New("something went wrong after the header")
	}))

	recorder := httptest.NewRecorder()
	adapter.ServeHTTP(recorder, httptest.NewRequest("GET", "/", nil))

	if recorder.Code != 200 {
		t.Fatalf("status = %d, want 200", recorder.Code)
	}
	if got := recorder.Body.String(); got != "partial" {
		t.Fatalf("body = %q, want the partial write only", got)
	}
}

func TestAdapterNilHandlerReturns503(t *testing.T) {
	adapter := nethttp.New(nil)
	recorder := httptest.NewRecorder()
	adapter.ServeHTTP(recorder, httptest.NewRequest("GET", "/", nil))

	if recorder.Code != 503 {
		t.Fatalf("status = %d, want 503", recorder.Code)
	}
}

func TestAdapterMaxBody(t *testing.T) {
	var length int
	adapter := nethttp.New(contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
		length = len(req.Body)
		return nil
	})).WithMaxBody(16)

	request := httptest.NewRequest("POST", "/", strings.NewReader(strings.Repeat("a", 100)))
	adapter.ServeHTTP(httptest.NewRecorder(), request)

	if length != 16 {
		t.Fatalf("body length = %d, want the 16 byte cap", length)
	}
}

func TestAdapterStreamsThroughTheFlusher(t *testing.T) {
	writer := &flushCountingWriter{header: http.Header{}}

	adapter := nethttp.New(contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
		sink.SetHeader("Content-Type", "text/event-stream")
		sink.WriteHeader(200)
		for i := 0; i < 3; i++ {
			if _, err := sink.Write([]byte("data: chunk\n\n")); err != nil {
				return err
			}
			if err := sink.Flush(); err != nil {
				return err
			}
		}
		return nil
	}))

	adapter.ServeHTTP(writer, httptest.NewRequest("GET", "/v1/chat/completions", nil))

	if writer.flushes != 3 {
		t.Fatalf("flushes = %d, want 3", writer.flushes)
	}
	if got := writer.Header().Get("Content-Type"); got != "text/event-stream" {
		t.Fatalf("Content-Type = %q", got)
	}
	if !strings.Contains(writer.body.String(), "data: chunk") {
		t.Fatalf("body = %q", writer.body.String())
	}
}

func TestAdapterToleratesAWriterWithoutFlusher(t *testing.T) {
	adapter := nethttp.New(contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
		if _, err := sink.Write([]byte("x")); err != nil {
			return err
		}
		return sink.Flush()
	}))

	recorder := httptest.NewRecorder()
	adapter.ServeHTTP(recorder, httptest.NewRequest("GET", "/", nil))
	if recorder.Body.String() != "x" {
		t.Fatalf("body = %q", recorder.Body.String())
	}
}

func TestRemoteIPHandlesOddAddresses(t *testing.T) {
	cases := map[string]string{
		"203.0.113.9:1234":  "203.0.113.9",
		"[2001:db8::1]:443": "2001:db8::1",
		"203.0.113.9":       "203.0.113.9",
		"":                  "",
	}
	for addr, want := range cases {
		request := httptest.NewRequest("GET", "/", nil)
		request.RemoteAddr = addr
		if got := nethttp.RemoteIP(request); got != want {
			t.Fatalf("RemoteIP(%q) = %q, want %q", addr, got, want)
		}
	}
	if got := nethttp.RemoteIP(nil); got != "" {
		t.Fatalf("RemoteIP(nil) = %q", got)
	}
}

// flushCountingWriter is a minimal http.ResponseWriter that also implements
// http.Flusher, so the adapter's flush path can be observed.
type flushCountingWriter struct {
	header  http.Header
	body    strings.Builder
	status  int
	flushes int
}

func (w *flushCountingWriter) Header() http.Header { return w.header }

func (w *flushCountingWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *flushCountingWriter) Write(p []byte) (int, error) { return w.body.Write(p) }

func (w *flushCountingWriter) Flush() { w.flushes++ }
