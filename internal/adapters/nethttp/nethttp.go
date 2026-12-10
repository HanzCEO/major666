// Package nethttp is the default transport adapter.
//
// It is the only package in the tree that imports net/http for serving. Its
// whole job is to translate between the standard library types and the
// transport neutral contract, which is roughly sixty lines of real work. A gin,
// echo, chi or fiber adapter is the same sixty lines against a different API,
// and no core code has to change when one is used instead.
package nethttp

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"major666/internal/core/contract"
)

// DefaultMaxBodyBytes caps how much of a request body is read.
const DefaultMaxBodyBytes int64 = 1 << 20

// Adapter binds a contract.Handler to an http.Handler.
type Adapter struct {
	handler contract.Handler
	maxBody int64
}

// New wraps a handler. A nil handler is replaced with one that always returns
// 503, so a wiring mistake cannot panic on the first request.
func New(handler contract.Handler) *Adapter {
	if handler == nil {
		handler = contract.HandlerFunc(func(ctx context.Context, req *contract.Request, sink contract.Sink) error {
			return contract.Errorf(503, "no handler configured")
		})
	}
	return &Adapter{handler: handler, maxBody: DefaultMaxBodyBytes}
}

// WithMaxBody overrides the request body cap.
func (a *Adapter) WithMaxBody(limit int64) *Adapter {
	if limit > 0 {
		a.maxBody = limit
	}
	return a
}

// ServeHTTP implements http.Handler.
func (a *Adapter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	req, err := a.buildRequest(r)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	sink := newSink(w)
	if err := a.handler.Handle(r.Context(), req, sink); err != nil {
		a.renderError(w, sink, err)
	}
}

// renderError writes a status for a handler failure, unless the handler already
// committed a response or the client has gone away.
func (a *Adapter) renderError(w http.ResponseWriter, sink *sink, err error) {
	if errors.Is(err, contract.ErrClosed) || errors.Is(err, context.Canceled) {
		return
	}
	if sink.committed() {
		return
	}
	status := contract.StatusOf(err)
	http.Error(w, http.StatusText(status), status)
}

// buildRequest converts an http.Request into a contract.Request.
func (a *Adapter) buildRequest(r *http.Request) (*contract.Request, error) {
	limit := a.maxBody
	if limit <= 0 {
		limit = DefaultMaxBodyBytes
	}

	var body []byte
	if r.Body != nil {
		read, err := io.ReadAll(io.LimitReader(r.Body, limit))
		if err != nil {
			return nil, err
		}
		body = read
	}

	headers := contract.NewHeaders()
	for key, values := range r.Header {
		for _, value := range values {
			headers.Add(key, value)
		}
	}

	path := r.URL.Path
	if path == "" {
		path = "/"
	}

	return &contract.Request{
		Method:     r.Method,
		Path:       path,
		RawQuery:   r.URL.RawQuery,
		Headers:    headers,
		Body:       body,
		RemoteIP:   RemoteIP(r),
		ReceivedAt: time.Now(),
	}, nil
}

// RemoteIP extracts the peer address without the port.
func RemoteIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return strings.TrimSpace(r.RemoteAddr)
	}
	return host
}

// sink adapts http.ResponseWriter to contract.Sink.
type sink struct {
	w           http.ResponseWriter
	flusher     http.Flusher
	wroteHeader bool
	status      int
	written     int
}

// newSink wraps a response writer.
func newSink(w http.ResponseWriter) *sink {
	s := &sink{w: w}
	if flusher, ok := w.(http.Flusher); ok {
		s.flusher = flusher
	}
	return s
}

// SetHeader sets a response header. Set-Cookie is special cased to append,
// because the session middleware and a login handler both want to set a cookie on
// the same response and replacing would silently drop one of them.
func (s *sink) SetHeader(key, value string) {
	if strings.EqualFold(key, "Set-Cookie") {
		s.w.Header().Add(key, value)
		return
	}
	s.w.Header().Set(key, value)
}

// WriteHeader commits the status once.
func (s *sink) WriteHeader(status int) {
	if s.wroteHeader {
		return
	}
	s.wroteHeader = true
	s.status = status
	s.w.WriteHeader(status)
}

// Write sends body bytes, committing an implicit 200 first.
func (s *sink) Write(p []byte) (int, error) {
	if !s.wroteHeader {
		s.WriteHeader(http.StatusOK)
	}
	n, err := s.w.Write(p)
	s.written += n
	return n, err
}

// Flush pushes buffered bytes to the client when the writer supports it.
func (s *sink) Flush() error {
	if s.flusher != nil {
		s.flusher.Flush()
	}
	return nil
}

// committed reports whether a status has been written.
func (s *sink) committed() bool { return s.wroteHeader }

// Status returns the committed status.
func (s *sink) Status() int { return s.status }

// Written returns how many bytes were written.
func (s *sink) Written() int { return s.written }

// Ensure the adapter satisfies http.Handler.
var _ http.Handler = (*Adapter)(nil)

// Ensure the sink satisfies contract.Sink.
var _ contract.Sink = (*sink)(nil)
