# Mounting major666 on your own framework

The honeypot core knows nothing about HTTP. It takes a request value, writes
through a tiny sink interface, then returns an error. That means the shipped
standard library adapter is a convenience, not a requirement.

If you already run gin, echo, chi or fiber, you can mount the whole honeypot
inside your existing process and keep your own server, your own TLS, and your
own logging.

## The three things an adapter must do

1. Read the method, the path, the raw query, the headers and the body into a
   `contract.Request`.
2. Resolve the peer address and store it in `RemoteIP`.
3. Give the core a `contract.Sink` that forwards `SetHeader`, `WriteHeader`,
   `Write` and `Flush`.

Nothing else is required. Middleware, routing, the leak surface and the
inference API all sit above that boundary.

## Wiring it up

```go
package main

import (
    "context"
    "net/http"

    "github.com/gin-gonic/gin"

    "major666/internal/adapters/nethttp"
    "major666/internal/assemble"
    "major666/internal/config"
    "major666/internal/core/contract"
)

func main() {
    opts, err := config.Compose(nil, "", nil)
    if err != nil {
        panic(err)
    }
    core, err := assemble.New(opts)
    if err != nil {
        panic(err)
    }

    engine := gin.New()
    engine.Any("/*path", func(c *gin.Context) {
        req := &contract.Request{
            Method:   c.Request.Method,
            Path:     c.Request.URL.Path,
            RawQuery: c.Request.URL.RawQuery,
            Headers:  contract.NewHeaders(),
            Body:     []byte(c.GetString("body")),
            RemoteIP: nethttp.RemoteIP(c.Request),
        }
        for key, values := range c.Request.Header {
            for _, value := range values {
                req.Headers.Add(key, value)
            }
        }

        ginSink := &sink{c: c}
        if err := core.Handle(c.Request.Context(), req, ginSink); err != nil {
            c.Status(contract.StatusOf(err))
        }
    })
    engine.Run(opts.ListenAddr)
}

type sink struct{ c *gin.Context }

func (s *sink) SetHeader(key, value string) { s.c.Header(key, value) }
func (s *sink) WriteHeader(status int)      { s.c.Status(status) }
func (s *sink) Write(p []byte) (int, error) { return s.c.Writer.Write(p) }
func (s *sink) Flush() error                { s.c.Writer.Flush(); return nil }
```

The same shape works for echo (`c.Request()`, `c.Response().Writer`) and for chi
(chi hands you a real `http.ResponseWriter`, which means the shipped adapter is
already enough).

## Using the library without a server

If you only want the fake files or the fake model, skip the assembly entirely.

```go
set, _ := secrets.Generate(opts)
br := brand.New(opts)
files := leak.New(br, set, opts)

payload, ok := files.Lookup(req.URL.Path)
```

Every subsystem is independent. The tokenizer does not import the core. The
sampler does not import the router. The leak builder imports neither.
