// Package honeypot is the public entry point.
//
// Everything under internal/ is unimportable by any program outside this module,
// because Go enforces that at the language level. This package is the supported
// surface. It re-exports the types an embedder needs and nothing else, so the
// internal layout stays free to change while the contract here stays stable.
//
// An existing Go program embeds the honeypot like this.
//
//	import (
//	    "net/http"
//
//	    "major666/honeypot"
//	)
//
//	func main() {
//	    opts := honeypot.DefaultOptions()
//	    opts.BrandName = "Voltaic Labs"
//	    opts.BrandDomain = "voltaiclabs.io"
//
//	    trap, err := honeypot.New(opts)
//	    if err != nil {
//	        panic(err)
//	    }
//
//	    // Mount it on your own mux, your own TLS, your own listener.
//	    mux := http.NewServeMux()
//	    mux.Handle("/", honeypot.HTTPHandler(trap))
//	    http.ListenAndServe(":8080", mux)
//	}
//
// The same value mounts on gin, echo or chi by translating the request into a
// honeypot.Request and handing over a honeypot.Sink. See docs/ADAPTERS.md and
// examples/rawtransport for a worked example that uses no HTTP framework at all.
package honeypot

import (
	"net/http"

	"major666/internal/adapters/nethttp"
	"major666/internal/assemble"
	"major666/internal/brand"
	"major666/internal/config"
	"major666/internal/core/contract"
	"major666/internal/core/options"
	"major666/internal/evidence"
	"major666/internal/report"
	"major666/internal/secrets"
)

// Options is the complete configuration of one honeypot instance. It is the
// single construction input, so an embedder never has to set environment
// variables or write a configuration file.
type Options = options.Options

// Runtime is a fully wired honeypot.
type Runtime = assemble.Runtime

// Request is the transport neutral form of one inbound request.
type Request = contract.Request

// Sink is the minimal write side a handler needs.
type Sink = contract.Sink

// Handler is the transport neutral request handler.
type Handler = contract.Handler

// Headers is a case insensitive multimap of request or response headers.
type Headers = contract.Headers

// Brand is the resolved fake company.
type Brand = brand.Brand

// SecretSet is the generated credential set.
type SecretSet = secrets.Set

// Recorder writes the evidence log.
type Recorder = evidence.Recorder

// EvidenceRecord is one line of the evidence log.
type EvidenceRecord = evidence.Record

// Summary is the aggregated evidence report.
type Summary = report.Summary

// SamplerMode and TarpitLevel are the two behaviour selectors.
type (
	SamplerMode = options.SamplerMode
	TarpitLevel = options.TarpitLevel
)

// The accepted sampler modes.
const (
	SamplerWarmup   = options.SamplerWarmup
	SamplerCoinflip = options.SamplerCoinflip
	SamplerDrift    = options.SamplerDrift
)

// The accepted tarpit levels.
const (
	TarpitOff        = options.TarpitOff
	TarpitMild       = options.TarpitMild
	TarpitAggressive = options.TarpitAggressive
)

// CredentialKind identifies one generated credential.
type CredentialKind = secrets.Kind

// The credential kinds, so an embedder never has to guess a string.
const (
	CredentialAppKey             = secrets.AppKey
	CredentialDatabasePassword   = secrets.DatabasePassword
	CredentialRedisPassword      = secrets.RedisPassword
	CredentialJWTSecret          = secrets.JWTSecret
	CredentialInferenceKey       = secrets.InferenceKey
	CredentialStripeLiveKey      = secrets.StripeLiveKey
	CredentialAWSAccessKeyID     = secrets.AWSAccessKeyID
	CredentialAWSSecretAccessKey = secrets.AWSSecretAccessKey
	CredentialHuggingFaceToken   = secrets.HuggingFaceToken
	CredentialSendGridKey        = secrets.SendGridKey
	CredentialSlackWebhook       = secrets.SlackWebhook
	CredentialSSHPrivateKey      = secrets.SSHPrivateKey
)

// DefaultOptions returns a complete, valid configuration.
func DefaultOptions() Options { return options.DefaultOptions() }

// New builds a honeypot from Options. The returned Runtime is safe for
// concurrent use and owns no listener, so the caller decides how it is served.
func New(opts Options) (*Runtime, error) { return assemble.New(opts) }

// HTTPHandler wraps a Runtime as a standard library http.Handler.
//
// This is the fast path for anybody already on net/http. It is a convenience
// rather than a requirement, because the core knows nothing about net/http.
//
// The name is deliberate. Handler is the transport neutral interface above, and
// a function of the same name would shadow it, so the net/http binding says what
// it returns.
func HTTPHandler(rt *Runtime) http.Handler {
	return nethttp.New(rt).WithMaxBody(int64(rt.Options.MaxBodyBytes))
}

// HTTPHandlerWithBodyLimit is HTTPHandler with an explicit request body cap.
func HTTPHandlerWithBodyLimit(rt *Runtime, limit int64) http.Handler {
	return nethttp.New(rt).WithMaxBody(limit)
}

// NewRequest builds a transport neutral request from its parts. It exists so a
// gin, echo or fiber adapter can construct one without reaching into internal
// packages.
func NewRequest(method, path, rawQuery string, headers map[string][]string, body []byte, remoteIP string) *Request {
	req := &Request{
		Method:   method,
		Path:     path,
		RawQuery: rawQuery,
		Headers:  contract.NewHeaders(),
		Body:     body,
		RemoteIP: remoteIP,
	}
	for key, values := range headers {
		for _, value := range values {
			req.Headers.Add(key, value)
		}
	}
	return req
}

// Compose builds Options from the three optional layers. Defaults apply first,
// then the JSON file, then the environment. Passing nil for getenv and an empty
// path skips both layers and returns the defaults.
//
// This is a convenience for the shipped command. An embedder that already knows
// its configuration should build an Options value directly.
func Compose(getenv func(string) string, configPath string, readFile func(string) ([]byte, error)) (Options, error) {
	return config.Compose(getenv, configPath, readFile)
}

// Summarise builds an evidence report from parsed records.
func Summarise(records []EvidenceRecord) Summary { return report.Build(records) }

// Credential returns one generated secret. The correlation id is returned
// alongside the value because that id is what ties a later use of the secret back
// to the leak path that exposed it.
func Credential(rt *Runtime, kind CredentialKind) (value, id string, ok bool) {
	if rt == nil || rt.Secrets == nil {
		return "", "", false
	}
	credential, found := rt.Secrets.Get(kind)
	if !found {
		return "", "", false
	}
	return credential.Value, credential.ID, true
}

// Leak is one fake file, flattened so the public surface does not have to name
// any internal type.
type Leak struct {
	Path          string
	Label         string
	ContentType   string
	Body          []byte
	CredentialIDs []string
}

// LookupLeak resolves a raw request path to a fake file, using the same
// normalisation the server uses, so an embedder gets the traversal handling for
// free.
func LookupLeak(rt *Runtime, path string) (Leak, bool) {
	if rt == nil || rt.Leaks == nil {
		return Leak{}, false
	}
	payload, ok := rt.Leaks.Lookup(path)
	if !ok {
		return Leak{}, false
	}
	return Leak{
		Path:          payload.Path,
		Label:         payload.Label,
		ContentType:   payload.ContentType,
		Body:          payload.Body,
		CredentialIDs: payload.CredentialIDs,
	}, true
}

// LeakPaths lists every fake file the runtime serves, sorted.
func LeakPaths(rt *Runtime) []string {
	if rt == nil || rt.Leaks == nil {
		return nil
	}
	return rt.Leaks.Paths()
}
