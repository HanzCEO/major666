// Package router is a transport neutral dispatcher over the contract types.
//
// It deliberately does not know what an http.Request is. It matches a method and
// a path, captures parameters, and runs an ordered middleware chain. The same
// router therefore works behind the standard library adapter, behind gin, behind
// echo, or behind a hand rolled server, because all of them reduce to the same
// three values: a context, a contract.Request and a contract.Sink.
package router

import (
	"context"
	"strings"

	"major666/internal/core/contract"
)

// Middleware wraps a handler.
type Middleware func(contract.Handler) contract.Handler

// Router dispatches requests.
type Router struct {
	routes     []*route
	middleware []Middleware
	notFound   contract.HandlerFunc
}

// route is one registered pattern.
type route struct {
	method   string
	pattern  string
	segments []segment
	handler  contract.HandlerFunc
}

// segment is a literal, a captured parameter, or a trailing catch all.
type segment struct {
	literal string
	param   string
	rest    bool
}

// New returns an empty router.
func New() *Router {
	return &Router{}
}

// Use appends middleware. Middleware runs in the order it was added, with the
// first one outermost.
func (r *Router) Use(middleware ...Middleware) {
	r.middleware = append(r.middleware, middleware...)
}

// NotFound overrides the default 404 behaviour.
func (r *Router) NotFound(handler contract.HandlerFunc) {
	r.notFound = handler
}

// Route registers a handler for a method and pattern. A method of "*" matches
// any verb. A pattern segment beginning with ":" captures a parameter, and a
// trailing "*" captures every remaining segment.
//
// The handler parameter is a plain function type rather than contract.Handler so
// that a method value such as s.landing can be registered directly.
func (r *Router) Route(method, pattern string, handler contract.HandlerFunc) {
	if handler == nil {
		return
	}
	r.routes = append(r.routes, &route{
		method:   strings.ToUpper(method),
		pattern:  pattern,
		segments: parsePattern(pattern),
		handler:  handler,
	})
}

// Get registers a GET handler.
func (r *Router) Get(pattern string, handler contract.HandlerFunc) { r.Route("GET", pattern, handler) }

// Post registers a POST handler.
func (r *Router) Post(pattern string, handler contract.HandlerFunc) {
	r.Route("POST", pattern, handler)
}

// Any registers a handler for every method.
func (r *Router) Any(pattern string, handler contract.HandlerFunc) { r.Route("*", pattern, handler) }

// Patterns returns every registered pattern, for documentation and the report
// command.
func (r *Router) Patterns() []string {
	out := make([]string, 0, len(r.routes))
	for _, registered := range r.routes {
		out = append(out, registered.method+" "+registered.pattern)
	}
	return out
}

// Chain returns the fully composed handler. Composing on demand rather than at
// registration keeps Use safe to call at any point.
func (r *Router) Chain() contract.Handler {
	var handler contract.Handler = contract.HandlerFunc(r.dispatch)
	for i := len(r.middleware) - 1; i >= 0; i-- {
		handler = r.middleware[i](handler)
	}
	return handler
}

// Handle makes Router satisfy contract.Handler so it can be nested.
func (r *Router) Handle(ctx context.Context, req *contract.Request, sink contract.Sink) error {
	return r.Chain().Handle(ctx, req, sink)
}

// dispatch resolves the route and calls it.
func (r *Router) dispatch(ctx context.Context, req *contract.Request, sink contract.Sink) error {
	matched, params := r.match(req.Method, req.Path)
	if matched == nil {
		if r.notFound != nil {
			return r.notFound(ctx, req, sink)
		}
		return contract.Errorf(404, "no route for %s %s", req.Method, req.Path)
	}
	req.Params = params
	req.Route = matched.pattern
	return matched.handler(ctx, req, sink)
}

// match finds the first route that accepts the method and path.
func (r *Router) match(method, path string) (*route, map[string]string) {
	requestSegments := splitPath(path)
	for _, candidate := range r.routes {
		if candidate.method != "*" && !strings.EqualFold(candidate.method, method) {
			continue
		}
		if !candidate.matchesShape(len(requestSegments)) {
			continue
		}
		params := make(map[string]string, 2)
		matched := true
		for i, patternSegment := range candidate.segments {
			if patternSegment.rest {
				params["path"] = strings.Join(requestSegments[i:], "/")
				break
			}
			if patternSegment.param != "" {
				params[patternSegment.param] = requestSegments[i]
				continue
			}
			if !strings.EqualFold(patternSegment.literal, requestSegments[i]) {
				matched = false
				break
			}
		}
		if matched {
			return candidate, params
		}
	}
	return nil, nil
}

// matchesShape reports whether a request with n segments could match.
func (rt *route) matchesShape(n int) bool {
	if len(rt.segments) == 0 {
		return n == 0
	}
	if rt.segments[len(rt.segments)-1].rest {
		return n >= len(rt.segments)-1
	}
	return n == len(rt.segments)
}

// parsePattern turns a pattern string into segments. A trailing "*" captures
// everything that remains, which is how the leak surface catches file paths of
// unknown depth without enumerating them.
func parsePattern(pattern string) []segment {
	raw := splitPath(pattern)
	out := make([]segment, len(raw))
	for i, piece := range raw {
		if piece == "*" {
			out[i] = segment{rest: true}
			continue
		}
		if strings.HasPrefix(piece, ":") && len(piece) > 1 {
			out[i] = segment{param: piece[1:]}
			continue
		}
		out[i] = segment{literal: piece}
	}
	return out
}

// splitPath normalises a path into segments. A trailing or leading slash is not
// significant, which stops "/pricing" and "/pricing/" becoming different pages.
func splitPath(path string) []string {
	trimmed := strings.Trim(path, "/")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "/")
}
