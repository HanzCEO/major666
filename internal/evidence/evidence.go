// Package evidence writes the record of what happened.
//
// A honeypot that collects an address is a honeypot that produces a spreadsheet.
// This one produces a chain. Each request records who connected, what they asked
// for, which credential they presented, which credential the response leaked, and
// how long they stayed. Joining the leak records against the use records gives
// the attribution path that makes a handoff to authorities worth reading.
//
// The package writes through io.Writer, so the destination is somebody else's
// decision. Standard output, a rotating file, a network socket and a test buffer
// are all the same to it. It imports no HTTP.
package evidence

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"major666/internal/core/contract"
)

// Record is one line of evidence.
type Record struct {
	Timestamp     time.Time         `json:"ts"`
	RequestID     string            `json:"request_id"`
	SessionID     string            `json:"session_id"`
	RemoteIP      string            `json:"remote_ip"`
	Method        string            `json:"method"`
	Path          string            `json:"path"`
	Route         string            `json:"route"`
	Query         string            `json:"query"`
	UserAgent     string            `json:"user_agent"`
	Headers       map[string]string `json:"headers"`
	Body          string            `json:"body"`
	BodyTruncated bool              `json:"body_truncated"`
	MatchedRule   string            `json:"matched_rule"`
	Status        int               `json:"status"`
	ResponseBytes int               `json:"response_bytes"`
	DwellMS       int64             `json:"dwell_ms"`
	ExposedIDs    []string          `json:"exposed_credential_ids"`
	PresentedIDs  []string          `json:"presented_credential_ids"`
	Error         string            `json:"error,omitempty"`
}

// CredentialLookup resolves secrets to correlation ids.
type CredentialLookup interface {
	// IDFor maps an exact secret value to its correlation id.
	IDFor(value string) (string, bool)
	// Scan returns the correlation ids of every secret contained in text.
	Scan(text string) []string
}

// Recorder serialises records to one or more writers.
type Recorder struct {
	mu      sync.Mutex
	writers []io.Writer
	maxBody int
	clock   func() time.Time
}

// New returns a recorder. A nil clock means time.Now. A non positive maxBody
// means the default cap.
func New(writers []io.Writer, maxBody int, clock func() time.Time) *Recorder {
	cleaned := make([]io.Writer, 0, len(writers))
	for _, writer := range writers {
		if writer != nil {
			cleaned = append(cleaned, writer)
		}
	}
	if maxBody <= 0 {
		maxBody = 4096
	}
	if clock == nil {
		clock = time.Now
	}
	return &Recorder{writers: cleaned, maxBody: maxBody, clock: clock}
}

// Write emits one record as a single JSONL line. The write happens under a lock
// so concurrent requests can never interleave inside a line.
func (r *Recorder) Write(record Record) error {
	if r == nil || len(r.writers) == 0 {
		return nil
	}
	if record.Timestamp.IsZero() {
		record.Timestamp = r.clock().UTC()
	}

	encoded, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("evidence: encode record: %w", err)
	}
	line := append(encoded, '\n')

	r.mu.Lock()
	defer r.mu.Unlock()

	var firstErr error
	for _, writer := range r.writers {
		if _, err := writer.Write(line); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if firstErr != nil {
		return fmt.Errorf("evidence: write record: %w", firstErr)
	}
	return nil
}

// Middleware records every request, including the ones that panic or abort.
func (r *Recorder) Middleware(lookup CredentialLookup) func(contract.Handler) contract.Handler {
	if r == nil {
		return func(next contract.Handler) contract.Handler { return next }
	}
	return func(next contract.Handler) contract.Handler {
		return contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) (err error) {
			started := r.clock()
			counter := &countingSink{inner: sink}

			defer func() {
				record := r.buildRecord(req, counter, started, err, lookup)
				// A failure to record must never fail the request, otherwise a
				// full disk becomes an outage.
				_ = r.Write(record)
			}()

			return next.Handle(ctx, req, counter)
		})
	}
}

// buildRecord assembles one record from the request, the response and the error.
func (r *Recorder) buildRecord(req *contract.Request, counter *countingSink, started time.Time, err error, lookup CredentialLookup) Record {
	record := Record{
		Timestamp:     r.clock().UTC(),
		Status:        counter.statusCode(),
		ResponseBytes: counter.written,
		DwellMS:       r.clock().Sub(started).Milliseconds(),
	}
	if req == nil {
		if err != nil {
			record.Error = err.Error()
		}
		return record
	}

	record.RequestID = req.RequestID
	record.SessionID = req.SessionID
	record.RemoteIP = req.RemoteIP
	record.Method = req.Method
	record.Path = req.Path
	record.Route = req.Route
	record.Query = req.RawQuery
	record.UserAgent = req.UserAgent()
	record.MatchedRule = req.MatchedRule
	record.Headers = selectedHeaders(req)
	record.ExposedIDs = append([]string(nil), req.ExposedCredentials...)

	if err != nil {
		record.Error = err.Error()
	}

	body, truncated := r.captureBody(req.Body)
	record.Body = body
	record.BodyTruncated = truncated

	if lookup != nil {
		record.PresentedIDs = presentedCredentials(req, body, lookup)
	}

	return record
}

// captureBody returns the body truncated and redacted.
//
// Redaction here means hostile bytes are neutralised rather than secrets being
// masked. An attacker can send arbitrary binary, and one unescaped control
// character is enough to make a line unreadable or a downstream parser unhappy.
// Invalid UTF-8 and control characters are therefore stripped while tabs and
// newlines survive, so the record stays a faithful copy of what was sent.
func (r *Recorder) captureBody(body []byte) (string, bool) {
	if len(body) == 0 {
		return "", false
	}
	truncated := false
	if len(body) > r.maxBody {
		body = body[:r.maxBody]
		truncated = true
	}
	return redact(strings.ToValidUTF8(string(body), "")), truncated
}

// redact strips control characters, keeping tabs and newlines.
func redact(text string) string {
	var sb strings.Builder
	sb.Grow(len(text))
	for _, r := range text {
		switch {
		case r == '\n' || r == '\t':
			sb.WriteRune(r)
		case r < 0x20 || r == 0x7f:
			continue
		default:
			sb.WriteRune(r)
		}
	}
	return sb.String()
}

// selectedHeaders returns the headers worth keeping. Everything else is noise,
// and storing everything would also store cookies that identify other people.
func selectedHeaders(req *contract.Request) map[string]string {
	if req == nil {
		return nil
	}
	out := make(map[string]string, 6)
	for _, key := range []string{
		"User-Agent", "Accept", "Accept-Language", "Content-Type",
		"X-Forwarded-For", "X-Real-Ip", "Referer",
	} {
		if value := req.Header(key); value != "" {
			out[key] = value
		}
	}
	return out
}

// presentedCredentials finds the credentials a request presented or carried.
func presentedCredentials(req *contract.Request, body string, lookup CredentialLookup) []string {
	seen := make(map[string]bool, 4)
	out := make([]string, 0, 4)

	add := func(ids []string) {
		for _, id := range ids {
			if id == "" || seen[id] {
				continue
			}
			seen[id] = true
			out = append(out, id)
		}
	}

	if header := req.Header("Authorization"); header != "" {
		value := header
		if len(value) > 7 && strings.EqualFold(value[:7], "bearer ") {
			value = strings.TrimSpace(value[7:])
		}
		if id, ok := lookup.IDFor(value); ok {
			add([]string{id})
		} else {
			add(lookup.Scan(value))
		}
	}
	if key := req.Header("X-Api-Key"); key != "" {
		if id, ok := lookup.IDFor(strings.TrimSpace(key)); ok {
			add([]string{id})
		}
	}
	if cookie, ok := req.Cookie("admin_session"); ok {
		add(lookup.Scan(cookie))
	}
	if body != "" {
		add(lookup.Scan(body))
	}
	if req.RawQuery != "" {
		add(lookup.Scan(req.RawQuery))
	}

	if len(out) == 0 {
		return nil
	}
	return out
}

// countingSink observes the status and the byte count without changing anything.
type countingSink struct {
	inner   contract.Sink
	status  int
	written int
}

// SetHeader forwards the header.
func (s *countingSink) SetHeader(key, value string) { s.inner.SetHeader(key, value) }

// WriteHeader records the first status and forwards it.
func (s *countingSink) WriteHeader(status int) {
	if s.status == 0 {
		s.status = status
	}
	s.inner.WriteHeader(status)
}

// Write records the byte count and forwards the bytes.
func (s *countingSink) Write(p []byte) (int, error) {
	if s.status == 0 {
		s.status = 200
	}
	written, err := s.inner.Write(p)
	s.written += written
	return written, err
}

// Flush forwards the flush.
func (s *countingSink) Flush() error { return s.inner.Flush() }

// statusCode returns the recorded status, defaulting to 200.
func (s *countingSink) statusCode() int {
	if s.status == 0 {
		return 200
	}
	return s.status
}

// Ensure the counting sink still satisfies the contract.
var _ contract.Sink = (*countingSink)(nil)
