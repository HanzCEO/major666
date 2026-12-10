// Package contract defines the transport neutral request and response types
// shared by every package in major666.
//
// Nothing in this package may import net/http or a web framework. That rule is
// what lets the honeypot core mount on the standard library mux, on gin, on
// echo, on chi, or on a bespoke server without any core code changing. The
// shipped nethttp adapter is one binding among many, not a requirement.
package contract

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"
)

// ErrClosed reports that the client went away mid response. A handler that
// sees this from a Sink write should stop working and return.
var ErrClosed = errors.New("contract: client closed the connection")

// Headers is a case insensitive multimap of request or response headers. It is
// a plain Go value so the core never has to reach for net/http.Header.
type Headers map[string][]string

// NewHeaders returns an empty header set ready for use.
func NewHeaders() Headers { return make(Headers) }

// Set replaces every value stored under key, matching key without case.
func (h Headers) Set(key, value string) {
	if h == nil {
		return
	}
	for k := range h {
		if strings.EqualFold(k, key) {
			h[k] = []string{value}
			return
		}
	}
	h[key] = []string{value}
}

// Add appends value under key, matching key without case.
func (h Headers) Add(key, value string) {
	if h == nil {
		return
	}
	for k := range h {
		if strings.EqualFold(k, key) {
			h[k] = append(h[k], value)
			return
		}
	}
	h[key] = []string{value}
}

// Get returns the first value stored under key, or an empty string.
func (h Headers) Get(key string) string {
	for k, v := range h {
		if strings.EqualFold(k, key) && len(v) > 0 {
			return v[0]
		}
	}
	return ""
}

// Values returns every value stored under key.
func (h Headers) Values(key string) []string {
	for k, v := range h {
		if strings.EqualFold(k, key) {
			return v
		}
	}
	return nil
}

// Del removes every entry matching key without case.
func (h Headers) Del(key string) {
	for k := range h {
		if strings.EqualFold(k, key) {
			delete(h, k)
		}
	}
}

// Clone returns a deep copy so middleware can mutate freely.
func (h Headers) Clone() Headers {
	out := make(Headers, len(h))
	for k, v := range h {
		cp := make([]string, len(v))
		copy(cp, v)
		out[k] = cp
	}
	return out
}

// Request is the transport neutral form of one inbound request.
type Request struct {
	Method     string
	Path       string
	RawQuery   string
	Headers    Headers
	Body       []byte
	RemoteIP   string
	RequestID  string
	SessionID  string
	Route      string
	Params     map[string]string
	ReceivedAt time.Time

	// ExposedCredentials is filled in by handlers that hand out secrets, so the
	// evidence layer can record which credential each request leaked. It is the
	// first half of the attribution chain, the second half being the credential
	// a later request presents.
	ExposedCredentials []string

	// MatchedRule is filled in by handlers that decided the request was an
	// attack, so the evidence log says what was detected rather than only what
	// was returned.
	MatchedRule string
}

// Header returns the first value for key.
func (r *Request) Header(key string) string {
	if r == nil {
		return ""
	}
	return r.Headers.Get(key)
}

// UserAgent returns the User-Agent header, or an empty string.
func (r *Request) UserAgent() string { return r.Header("User-Agent") }

// Query parses the raw query string. A malformed query yields whatever values
// could be recovered rather than an error, because a honeypot should never
// refuse to look at what the attacker sent.
func (r *Request) Query() url.Values {
	if r == nil || r.RawQuery == "" {
		return url.Values{}
	}
	values, err := url.ParseQuery(r.RawQuery)
	if err != nil && values == nil {
		return url.Values{}
	}
	return values
}

// QueryGet returns the first value for key in the query string.
func (r *Request) QueryGet(key string) string { return r.Query().Get(key) }

// Param returns a router captured path parameter.
func (r *Request) Param(key string) string {
	if r == nil || r.Params == nil {
		return ""
	}
	return r.Params[key]
}

// Cookie returns the named cookie value from the Cookie header.
func (r *Request) Cookie(name string) (string, bool) {
	if r == nil {
		return "", false
	}
	raw := r.Header("Cookie")
	for _, part := range strings.Split(raw, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		key, value, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		if strings.TrimSpace(key) != name {
			continue
		}
		value = strings.TrimSpace(value)
		if unescaped, err := url.QueryUnescape(value); err == nil {
			return unescaped, true
		}
		return value, true
	}
	return "", false
}

// BodyString returns the request body as a string.
func (r *Request) BodyString() string {
	if r == nil {
		return ""
	}
	return string(r.Body)
}

// JSON decodes the request body into v.
func (r *Request) JSON(v any) error {
	if r == nil || len(r.Body) == 0 {
		return fmt.Errorf("contract: empty request body")
	}
	return json.Unmarshal(r.Body, v)
}

// FormValue returns the first value for key from the request body, decoded as a
// url encoded form, falling back to the query string. The lookup is deliberate
// about accepting junk, because attackers send junk.
func (r *Request) FormValue(key string) string {
	if r == nil {
		return ""
	}
	if len(r.Body) > 0 {
		if values, err := url.ParseQuery(string(r.Body)); err == nil {
			if v := values.Get(key); v != "" {
				return v
			}
		}
	}
	return r.QueryGet(key)
}

// Sink is the minimal write side a handler needs. It mirrors the shape of any
// HTTP response writer without importing one, and Flush keeps streaming honest.
type Sink interface {
	SetHeader(key, value string)
	WriteHeader(status int)
	Write(p []byte) (int, error)
	Flush() error
}

// Handler processes one request. Returning an error is not a protocol error on
// its own, the middleware decides how to render it.
type Handler interface {
	Handle(ctx context.Context, req *Request, sink Sink) error
}

// HandlerFunc adapts a function to the Handler interface.
type HandlerFunc func(ctx context.Context, req *Request, sink Sink) error

// Handle calls f.
func (f HandlerFunc) Handle(ctx context.Context, req *Request, sink Sink) error {
	return f(ctx, req, sink)
}

// Response is the transport neutral form of one response. Body is a reader so
// large or streamed bodies never have to be materialised in memory.
type Response struct {
	Status  int
	Headers Headers
	Body    io.Reader
	Length  int64
}

// WriteTo renders the response through sink.
func (r *Response) WriteTo(sink Sink) error {
	if r == nil || sink == nil {
		return nil
	}
	for key, values := range r.Headers {
		for _, value := range values {
			sink.SetHeader(key, value)
		}
	}
	if r.Status != 0 {
		sink.WriteHeader(r.Status)
	}
	if r.Body == nil {
		return nil
	}
	if _, err := io.Copy(sink, r.Body); err != nil {
		return err
	}
	return nil
}

// Text builds a plain text response.
func Text(status int, body string) *Response {
	return &Response{
		Status:  status,
		Headers: Headers{"Content-Type": {"text/plain; charset=utf-8"}},
		Body:    strings.NewReader(body),
		Length:  int64(len(body)),
	}
}

// HTML builds a text/html response.
func HTML(status int, body string) *Response {
	return &Response{
		Status:  status,
		Headers: Headers{"Content-Type": {"text/html; charset=utf-8"}},
		Body:    strings.NewReader(body),
		Length:  int64(len(body)),
	}
}

// JSON builds an application/json response.
func JSON(status int, v any) (*Response, error) {
	encoded, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("contract: marshal response: %w", err)
	}
	return &Response{
		Status:  status,
		Headers: Headers{"Content-Type": {"application/json; charset=utf-8"}},
		Body:    bytes.NewReader(encoded),
		Length:  int64(len(encoded)),
	}, nil
}

// Empty builds a response with no body.
func Empty(status int) *Response { return &Response{Status: status} }

// Raw builds a response around an arbitrary body reader and content type.
func Raw(status int, contentType string, body io.Reader, length int64) *Response {
	return &Response{
		Status:  status,
		Headers: Headers{"Content-Type": {contentType}},
		Body:    body,
		Length:  length,
	}
}

// Error is a handler failure that carries the status code the middleware should
// render.
type Error struct {
	Status  int
	Message string
	Err     error
}

// Error implements error.
func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Message != "" {
		return e.Message
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return fmt.Sprintf("contract: error %d", e.Status)
}

// Unwrap exposes the wrapped cause.
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// Errorf builds an Error with a formatted message.
func Errorf(status int, format string, args ...any) *Error {
	return &Error{Status: status, Message: fmt.Sprintf(format, args...)}
}

// StatusOf reports the status carried by err, defaulting to 500.
func StatusOf(err error) int {
	var handlerErr *Error
	if errors.As(err, &handlerErr) && handlerErr.Status != 0 {
		return handlerErr.Status
	}
	return 500
}
