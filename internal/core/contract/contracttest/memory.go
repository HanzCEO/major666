// Package contracttest provides transport neutral test doubles for the
// contract package. It exists so every package in major666 can assert on
// responses without importing net/http or starting a server.
package contracttest

import (
	"bytes"
	"sync"

	"major666/internal/core/contract"
)

// MemorySink is an in memory contract.Sink that records everything written to
// it. It is safe for concurrent use.
type MemorySink struct {
	mu       sync.Mutex
	header   contract.Headers
	status   int
	body     bytes.Buffer
	flushes  int
	written  int
	headers  int
	writeErr error
}

// NewMemorySink returns an empty sink.
func NewMemorySink() *MemorySink {
	return &MemorySink{header: contract.NewHeaders()}
}

// SetHeader records a header value.
func (s *MemorySink) SetHeader(key, value string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.headers++
	s.header.Set(key, value)
}

// WriteHeader records the first status code seen. Later calls are ignored, which
// matches how a real HTTP response behaves.
func (s *MemorySink) WriteHeader(status int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.status != 0 {
		return
	}
	s.status = status
}

// Write appends to the recorded body.
func (s *MemorySink) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.writeErr != nil {
		return 0, s.writeErr
	}
	n, err := s.body.Write(p)
	s.written += n
	return n, err
}

// Flush records that a flush happened. Streaming tests assert on this count.
func (s *MemorySink) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flushes++
	return nil
}

// SetWriteError makes every later Write fail with err, which is how a closed
// client is simulated.
func (s *MemorySink) SetWriteError(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writeErr = err
}

// Status returns the recorded status code, or zero when none was written.
func (s *MemorySink) Status() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status
}

// Body returns the recorded body.
func (s *MemorySink) Body() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.body.String()
}

// BytesWritten returns the number of bytes accepted by Write.
func (s *MemorySink) BytesWritten() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.written
}

// Flushes returns how many times Flush was called.
func (s *MemorySink) Flushes() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.flushes
}

// HeaderSetCount returns how many SetHeader calls were made.
func (s *MemorySink) HeaderSetCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.headers
}

// Header returns the recorded headers.
func (s *MemorySink) Header() contract.Headers {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.header.Clone()
}

// HeaderValue returns the first recorded value for key.
func (s *MemorySink) HeaderValue(key string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.header.Get(key)
}

// Ensure MemorySink satisfies the sink contract.
var _ contract.Sink = (*MemorySink)(nil)
