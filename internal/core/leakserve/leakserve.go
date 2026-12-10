// Package leakserve exposes the fake production files over the router.
//
// The leak package builds the bytes and knows nothing about requests. This is the
// thin binding between the two, and it is also where the attribution chain
// starts. When a payload is served, its credential ids are stamped onto the
// request so the evidence layer records exactly which secret left the building
// and by which door.
package leakserve

import (
	"bytes"
	"context"

	"major666/internal/core/contract"
	"major666/internal/leak"
)

// Handler serves the leak surface.
type Handler struct {
	builder *leak.Builder
}

// New returns a handler over a leak builder.
func New(builder *leak.Builder) *Handler {
	return &Handler{builder: builder}
}

// Serve answers one request, or returns a 404 that looks like a plain server.
func (h *Handler) Serve(ctx context.Context, req *contract.Request, sink contract.Sink) error {
	if h == nil || h.builder == nil || req == nil {
		return contract.Errorf(404, "not found")
	}

	payload, ok := h.builder.Lookup(req.Path)
	if !ok {
		return contract.Errorf(404, "not found")
	}

	// Stamp the exposure before writing, so the evidence layer sees it even if
	// the client disconnects halfway through the body.
	req.ExposedCredentials = payload.CredentialIDs
	req.MatchedRule = "leak:" + payload.Label

	response := contract.Raw(200, payload.ContentType, bytes.NewReader(payload.Body), int64(len(payload.Body)))
	return response.WriteTo(sink)
}

// Register mounts the handler as a catch all. Specific routes must be registered
// first, because the router returns the first match and this pattern matches
// every path.
func (h *Handler) Register(r interface {
	Any(pattern string, handler contract.HandlerFunc)
}) {
	if r == nil || h == nil {
		return
	}
	r.Any("/*", contract.HandlerFunc(h.Serve))
}
