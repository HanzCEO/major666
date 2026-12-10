package evidence_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"major666/internal/core/contract"
	"major666/internal/core/contract/contracttest"
	"major666/internal/evidence"
)

// fakeLookup resolves a small fixed credential set.
type fakeLookup struct {
	values map[string]string
}

func (f fakeLookup) IDFor(value string) (string, bool) {
	id, ok := f.values[value]
	return id, ok
}

func (f fakeLookup) Scan(text string) []string {
	var out []string
	for value, id := range f.values {
		if value != "" && strings.Contains(text, value) {
			out = append(out, id)
		}
	}
	return out
}

func fixedClock(at time.Time) func() time.Time {
	return func() time.Time { return at }
}

// lines splits a JSONL buffer into records.
func lines(t *testing.T, buf *bytes.Buffer) []evidence.Record {
	t.Helper()
	out := make([]evidence.Record, 0, 8)
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if line == "" {
			continue
		}
		var record evidence.Record
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("a line is not valid JSON (%v): %q", err, line)
		}
		out = append(out, record)
	}
	return out
}

func TestEveryRequestProducesOneCompleteRecord(t *testing.T) {
	var buf bytes.Buffer
	at := time.Date(2026, 3, 14, 9, 0, 0, 0, time.UTC)
	recorder := evidence.New([]io.Writer{&buf}, 1024, fixedClock(at))

	lookup := fakeLookup{values: map[string]string{"ksk_live_ABCD1234_secret": "ABCD1234"}}
	handler := recorder.Middleware(lookup)(contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
		req.MatchedRule = "leak/dotenv"
		req.ExposedCredentials = []string{"ABCD1234", "EF567890"}
		sink.SetHeader("Content-Type", "text/plain")
		sink.WriteHeader(200)
		_, err := sink.Write([]byte("body bytes"))
		return err
	}))

	headers := contract.NewHeaders()
	headers.Set("Authorization", "Bearer ksk_live_ABCD1234_secret")
	headers.Set("User-Agent", "sqlmap/1.7")
	headers.Set("Accept", "*/*")

	req := &contract.Request{
		Method:    "GET",
		Path:      "/.env",
		RawQuery:  "debug=1",
		Headers:   headers,
		Body:      []byte("username=admin"),
		RemoteIP:  "203.0.113.9",
		RequestID: "req-1",
		SessionID: "sess-1",
	}

	sink := contracttest.NewMemorySink()
	if err := handler.Handle(context.Background(), req, sink); err != nil {
		t.Fatalf("handler returned an error: %v", err)
	}

	records := lines(t, &buf)
	if len(records) != 1 {
		t.Fatalf("expected one record, got %d", len(records))
	}
	record := records[0]

	if record.Timestamp.IsZero() {
		t.Fatal("timestamp is missing")
	}
	if record.RequestID != "req-1" {
		t.Fatalf("request id = %q", record.RequestID)
	}
	if record.SessionID != "sess-1" {
		t.Fatalf("session id = %q", record.SessionID)
	}
	if record.RemoteIP != "203.0.113.9" {
		t.Fatalf("remote ip = %q", record.RemoteIP)
	}
	if record.Method != "GET" || record.Path != "/.env" {
		t.Fatalf("method and path = %q %q", record.Method, record.Path)
	}
	if record.Query != "debug=1" {
		t.Fatalf("query = %q", record.Query)
	}
	if record.UserAgent != "sqlmap/1.7" {
		t.Fatalf("user agent = %q", record.UserAgent)
	}
	if record.Body != "username=admin" {
		t.Fatalf("body = %q", record.Body)
	}
	if record.BodyTruncated {
		t.Fatal("a short body was marked truncated")
	}
	if record.MatchedRule != "leak/dotenv" {
		t.Fatalf("matched rule = %q", record.MatchedRule)
	}
	if record.Status != 200 {
		t.Fatalf("status = %d", record.Status)
	}
	if record.ResponseBytes != len("body bytes") {
		t.Fatalf("response bytes = %d", record.ResponseBytes)
	}
	if len(record.ExposedIDs) != 2 {
		t.Fatalf("exposed ids = %v", record.ExposedIDs)
	}
	if len(record.PresentedIDs) != 1 || record.PresentedIDs[0] != "ABCD1234" {
		t.Fatalf("presented ids = %v", record.PresentedIDs)
	}
	if record.Headers["User-Agent"] != "sqlmap/1.7" {
		t.Fatalf("selected headers = %v", record.Headers)
	}
}

func TestBodyIsTruncated(t *testing.T) {
	var buf bytes.Buffer
	recorder := evidence.New([]io.Writer{&buf}, 16, fixedClock(time.Now()))
	handler := recorder.Middleware(nil)(contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
		return nil
	}))

	req := &contract.Request{
		Method:  "POST",
		Path:    "/admin/login",
		Headers: contract.NewHeaders(),
		Body:    []byte(strings.Repeat("a", 100)),
	}
	if err := handler.Handle(context.Background(), req, contracttest.NewMemorySink()); err != nil {
		t.Fatalf("handler returned an error: %v", err)
	}

	record := lines(t, &buf)[0]
	if !record.BodyTruncated {
		t.Fatal("the body was not marked truncated")
	}
	if len(record.Body) != 16 {
		t.Fatalf("body length = %d, want 16", len(record.Body))
	}
}

func TestPanicStillProducesARecord(t *testing.T) {
	var buf bytes.Buffer
	recorder := evidence.New([]io.Writer{&buf}, 256, fixedClock(time.Now()))

	// Recover sits inside the evidence middleware in the real chain, so a panic
	// arrives here as an error. Simulate that.
	handler := recorder.Middleware(nil)(contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
		return contract.Errorf(500, "recovered panic: handler exploded")
	}))

	req := &contract.Request{Method: "GET", Path: "/boom", Headers: contract.NewHeaders(), RemoteIP: "203.0.113.9"}

	// The middleware deliberately propagates the handler error so the transport
	// can render it. What matters here is that the failure still produced a
	// record, so the error is expected rather than fatal.
	err := handler.Handle(context.Background(), req, contracttest.NewMemorySink())
	if err == nil {
		t.Fatal("the handler error was swallowed by the recorder")
	}
	if status := contract.StatusOf(err); status != 500 {
		t.Fatalf("StatusOf = %d, want 500", status)
	}

	records := lines(t, &buf)
	if len(records) != 1 {
		t.Fatalf("a failing request produced %d records, want 1", len(records))
	}
	if !strings.Contains(records[0].Error, "handler exploded") {
		t.Fatalf("error = %q", records[0].Error)
	}
	if records[0].Path != "/boom" {
		t.Fatalf("path = %q", records[0].Path)
	}
}

func TestConcurrentWritesProduceWellFormedLines(t *testing.T) {
	var buf bytes.Buffer
	recorder := evidence.New([]io.Writer{&buf}, 256, fixedClock(time.Now()))
	handler := recorder.Middleware(nil)(contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
		return contract.Text(200, strings.Repeat("x", 200)).WriteTo(sink)
	}))

	const workers = 24
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			req := &contract.Request{
				Method:    "GET",
				Path:      "/.env",
				Headers:   contract.NewHeaders(),
				RemoteIP:  "203.0.113.9",
				RequestID: "req",
			}
			_ = handler.Handle(context.Background(), req, contracttest.NewMemorySink())
		}(i)
	}
	wg.Wait()

	records := lines(t, &buf)
	if len(records) != workers {
		t.Fatalf("expected %d records, got %d", workers, len(records))
	}
}

func TestSessionGrouping(t *testing.T) {
	var buf bytes.Buffer
	recorder := evidence.New([]io.Writer{&buf}, 256, fixedClock(time.Now()))
	handler := recorder.Middleware(nil)(contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
		return nil
	}))

	for i := 0; i < 3; i++ {
		req := &contract.Request{
			Method:    "GET",
			Path:      "/pricing",
			Headers:   contract.NewHeaders(),
			SessionID: "session-abc",
		}
		if err := handler.Handle(context.Background(), req, contracttest.NewMemorySink()); err != nil {
			t.Fatalf("handler returned an error: %v", err)
		}
	}

	records := lines(t, &buf)
	if len(records) != 3 {
		t.Fatalf("expected three records, got %d", len(records))
	}
	for i, record := range records {
		if record.SessionID != "session-abc" {
			t.Fatalf("record %d has session %q", i, record.SessionID)
		}
	}
}

func TestScanFindsCredentialsInTheBody(t *testing.T) {
	var buf bytes.Buffer
	recorder := evidence.New([]io.Writer{&buf}, 4096, fixedClock(time.Now()))
	lookup := fakeLookup{values: map[string]string{"sk_live_ABCD1234xyz": "ABCD1234"}}

	handler := recorder.Middleware(lookup)(contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
		return nil
	}))

	req := &contract.Request{
		Method:  "POST",
		Path:    "/v1/chat/completions",
		Headers: contract.NewHeaders(),
		Body:    []byte(`{"note":"key is sk_live_ABCD1234xyz"}`),
	}
	if err := handler.Handle(context.Background(), req, contracttest.NewMemorySink()); err != nil {
		t.Fatalf("handler returned an error: %v", err)
	}

	record := lines(t, &buf)[0]
	if len(record.PresentedIDs) != 1 || record.PresentedIDs[0] != "ABCD1234" {
		t.Fatalf("presented ids = %v", record.PresentedIDs)
	}
}

func TestRecorderWritesToEveryWriter(t *testing.T) {
	var first, second bytes.Buffer
	recorder := evidence.New([]io.Writer{&first, &second}, 256, fixedClock(time.Now()))
	if err := recorder.Write(evidence.Record{RequestID: "x"}); err != nil {
		t.Fatalf("Write returned an error: %v", err)
	}
	if first.Len() == 0 || second.Len() == 0 {
		t.Fatalf("writers received %d and %d bytes", first.Len(), second.Len())
	}
	if first.String() != second.String() {
		t.Fatal("the writers received different content")
	}
}

func TestNilRecorderIsSafe(t *testing.T) {
	var recorder *evidence.Recorder
	if err := recorder.Write(evidence.Record{}); err != nil {
		t.Fatalf("nil Write = %v", err)
	}
	handler := recorder.Middleware(nil)(contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
		return nil
	}))
	if err := handler.Handle(context.Background(), &contract.Request{Headers: contract.NewHeaders()}, contracttest.NewMemorySink()); err != nil {
		t.Fatalf("nil recorder middleware = %v", err)
	}
}

func TestBodyIsRedacted(t *testing.T) {
	var buf bytes.Buffer
	recorder := evidence.New([]io.Writer{&buf}, 4096, fixedClock(time.Now()))
	handler := recorder.Middleware(nil)(contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
		return nil
	}))

	req := &contract.Request{
		Method:  "POST",
		Path:    "/admin/login",
		Headers: contract.NewHeaders(),
		// A NUL byte, a bell, a tab, a newline and invalid UTF-8.
		Body: []byte("a\x00b\x07c\td\ne\xff\xfe"),
	}
	if err := handler.Handle(context.Background(), req, contracttest.NewMemorySink()); err != nil {
		t.Fatalf("handler returned an error: %v", err)
	}

	record := lines(t, &buf)[0]
	if strings.ContainsRune(record.Body, 0x00) {
		t.Fatalf("the body still contains a NUL byte: %q", record.Body)
	}
	if strings.ContainsRune(record.Body, 0x07) {
		t.Fatalf("the body still contains a bell: %q", record.Body)
	}
	if strings.Contains(record.Body, "\uFFFD") {
		t.Fatalf("the body contains a replacement character: %q", record.Body)
	}
	if !strings.Contains(record.Body, "\t") {
		t.Fatalf("the tab was stripped: %q", record.Body)
	}
	if !strings.Contains(record.Body, "\n") {
		t.Fatalf("the newline was stripped: %q", record.Body)
	}
	if !strings.Contains(record.Body, "abc") {
		t.Fatalf("the readable content was lost: %q", record.Body)
	}
}
