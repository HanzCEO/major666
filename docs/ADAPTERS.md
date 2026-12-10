# Mounting major666 on your own framework

The honeypot core knows nothing about HTTP. It takes a request value, writes
through a tiny sink interface, then returns an error. That means the shipped
standard library adapter is a convenience rather than a requirement.

If you already run gin, echo, chi or fiber, you can mount the whole honeypot
inside your existing process and keep your own server, your own TLS and your own
logging.

## Import the public package

Everything under `internal/` is unimportable from outside this module, because Go
enforces that at the language level. The supported surface is the root package.

```go
import "major666/honeypot"
```

That package re-exports the types an embedder needs. Nothing else is stable API.

## The three things an adapter must do

1. Read the method, the path, the raw query, the headers and the body into a
   `honeypot.Request`.
2. Resolve the peer address and store it in `RemoteIP`.
3. Give the core a `honeypot.Sink` that forwards `SetHeader`, `WriteHeader`,
   `Write` and `Flush`.

Nothing else is required. Middleware, routing, the leak surface and the inference
API all sit above that boundary.

## The zero framework path

`examples/rawtransport` mounts the honeypot on a plain TCP listener with no HTTP
framework at all. There is not a single `net/http` import in the file. Run it.

```sh
go run ./examples/rawtransport -addr 127.0.0.1:9090
curl -s http://127.0.0.1:9090/.env
```

Read that file if you want the shortest possible answer to "what does an adapter
actually do". It is about forty lines of real work.

## Standard library

```go
package main

import (
    "net/http"

    "major666/honeypot"
)

func main() {
    opts := honeypot.DefaultOptions()
    trap, err := honeypot.New(opts)
    if err != nil {
        panic(err)
    }

    mux := http.NewServeMux()
    mux.Handle("/", honeypot.HTTPHandler(trap))
    http.ListenAndServe(opts.ListenAddr, mux)
}
```

## gin

The important detail is reading the body from the request stream. A gin context
does not buffer the body for you. The adapter therefore reads it explicitly.

```go
package main

import (
    "io"

    "github.com/gin-gonic/gin"

    "major666/honeypot"
)

func main() {
    opts := honeypot.DefaultOptions()
    trap, err := honeypot.New(opts)
    if err != nil {
        panic(err)
    }

    engine := gin.New()
    engine.Any("/*path", func(c *gin.Context) {
        body, err := io.ReadAll(io.LimitReader(c.Request.Body, int64(opts.MaxBodyBytes)))
        if err != nil {
            c.Status(400)
            return
        }

        req := honeypot.NewRequest(
            c.Request.Method,
            c.Request.URL.Path,
            c.Request.URL.RawQuery,
            c.Request.Header,
            body,
            c.ClientIP(),
        )

        if err := trap.Handle(c.Request.Context(), req, &ginSink{c: c}); err != nil {
            c.Status(500)
        }
    })
    engine.Run(opts.ListenAddr)
}

type ginSink struct{ c *gin.Context }

func (s *ginSink) SetHeader(key, value string) { s.c.Header(key, value) }
func (s *ginSink) WriteHeader(status int)      { s.c.Status(status) }
func (s *ginSink) Write(p []byte) (int, error) { return s.c.Writer.Write(p) }
func (s *ginSink) Flush() error                { s.c.Writer.Flush(); return nil }
```

## echo

Echo is the same shape against a different API.

```go
func mount(e *echo.Echo, trap *honeypot.Runtime) {
    e.Any("/*", func(c echo.Context) error {
        request := c.Request()
        body, err := io.ReadAll(io.LimitReader(request.Body, 1<<20))
        if err != nil {
            return c.NoContent(400)
        }

        req := honeypot.NewRequest(
            request.Method,
            request.URL.Path,
            request.URL.RawQuery,
            request.Header,
            body,
            c.RealIP(),
        )

        if err := trap.Handle(request.Context(), req, &echoSink{response: c.Response()}); err != nil {
            return c.NoContent(500)
        }
        return nil
    })
}

type echoSink struct{ response *echo.Response }

func (s *echoSink) SetHeader(key, value string) { s.response.Header().Set(key, value) }
func (s *echoSink) WriteHeader(status int)      { s.response.WriteHeader(status) }
func (s *echoSink) Write(p []byte) (int, error) { return s.response.Write(p) }
func (s *echoSink) Flush() error                { return nil }
```

## chi

chi hands you a real `http.ResponseWriter`, which means the shipped adapter is
already enough. No wrapper needed.

```go
router := chi.NewRouter()
router.Handle("/*", honeypot.HTTPHandler(trap))
```

## Using the library without a server

If you only want the fake files or the fake model, skip the runtime entirely and
build the pieces. Each subsystem is an independent package. The facade exposes
the ones an embedder is most likely to want.

```go
opts := honeypot.DefaultOptions()
trap, err := honeypot.New(opts)
if err != nil {
    return err
}

// One credential, for an embedder that wants to plant the bait itself. The id
// is what ties a later use of the value back to the file that leaked it.
value, correlationID, ok := honeypot.Credential(trap, honeypot.CredentialInferenceKey)
if ok {
    fmt.Printf("planted %s as %s\n", correlationID, value)
}

// The leak surface, with the same path normalisation the server uses.
leak, ok := honeypot.LookupLeak(trap, "/static/../.env")
if ok {
    fmt.Printf("%s serves %d bytes and exposes %v\n", leak.Path, len(leak.Body), leak.CredentialIDs)
}
```

The `Credential` and `LookupLeak` helpers exist so the public surface never has
to name an internal type. `CredentialKind` and `Leak` are plain values.
