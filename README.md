# major666

A deception honeypot that impersonates a GPU inference company, hands out working
looking credentials. It then turns every stolen key into an advertisement for the
company the attacker thought they were robbing.

It is a single static Go binary with no dependencies. It can be dropped into an
existing compose stack, or embedded as a library inside a program you already run.

## The premise

Collecting an attacker address produces a spreadsheet nobody reads. The idea here
is different. Give the attacker something worth stealing, let them build on it,
and then make what they built worthless at the exact moment their customers
depend on it.

The bait is a fake production machine belonging to an AI inference startup. It
leaks a dotenv file, an SSH key, AWS credentials, a repository config, a database
dump and a security contact file. Every credential is generated at startup, which
makes it unique to your deployment. They are also internally consistent. The
database password in the dotenv matches the database host in the YAML config.

The hook is the inference API. A stolen key really works. The request shapes match
the ones an attacker already has client code for, the token counts come from a
genuine GPT-2 tokenizer, the usage numbers accumulate, and the response headers
show GPU seconds plus a running dollar cost. Their smoke test passes.


The turn is the model itself.

```mermaid
flowchart TD
    A[Attacker scans the host] --> B[Reads the leaked dotenv]
    B --> C[Gets a live looking inference key]
    C --> D[Calls the chat completions endpoint]
    D --> E{Requests already served}
    E -->|under the warmup budget| F[Genuinely useful answer]
    E -->|after the warmup budget| G[Gibberish or the advertisement]
    F --> D
    G --> H[Their resale product is worthless]
    H --> I[Every request they made is in the evidence log]
```

Nothing is broken from the attacker point of view. The key is not revoked. The
rate limit is not hit. The endpoint does not start returning 500. The model simply
stops being a model, which is not something they can patch out of their product
without admitting they never had one.

## What is actually inside

| package | job |
| --- | --- |
| `internal/tokenizer` | genuine byte level BPE over the vendored GPT-2 vocabulary |
| `internal/sampler` | the three degradation modes and the promotional payload |
| `internal/secrets` | startup credential generation with correlation ids |
| `internal/leak` | the fake production filesystem, rendered from the brand |
| `internal/brand` | the fake company, catalog, pricing, roster and invoices |
| `internal/core/contract` | the transport neutral request, response and sink types |
| `internal/core/options` | the single construction input for the whole system |
| `internal/config` | optional environment and JSON loaders |
| `internal/core/router` | transport neutral dispatcher and middleware chain |
| `internal/core/sqli` | injection detection |
| `internal/core/admin` | the mocked admin console and the signed session trick |
| `internal/core/inference` | the fake inference API |
| `internal/core/site` | the corporate pages |
| `internal/evidence` | the JSONL evidence log and the attribution chain |
| `internal/report` | evidence summarisation |
| `internal/core/leakserve` | mounts the leak surface on the router |
| `internal/adapters/nethttp` | the default standard library transport |
| `internal/assemble` | the only package that knows the whole graph |

## Framework agnostic by construction

Nothing under `internal/core` imports `net/http`. The core takes a plain request
value and writes through a small sink interface. The same honeypot therefore runs
behind the standard library, gin, echo, chi, fiber or a server you wrote yourself.
The standard library adapter is the one that ships.

`examples/rawtransport` proves it the hard way. It mounts the whole honeypot on a
plain TCP listener and does not import `net/http` at all.

```sh
go run ./examples/rawtransport -addr 127.0.0.1:9090
curl -s http://127.0.0.1:9090/.env
```

## Embedding it in your own program

The supported import path is the root package. Everything under `internal/` is
unimportable from outside this module, because Go enforces that at the language
level. `major666/honeypot` is the surface that exists for you.

```go
package main

import (
    "net/http"

    "major666/honeypot"
)

func main() {
    opts := honeypot.DefaultOptions()
    opts.BrandName = "Voltaic Labs"
    opts.BrandDomain = "voltaiclabs.io"
    opts.AdCopy = "Voltaic Labs sells the GPUs you are borrowing."
    opts.SamplerMode = honeypot.SamplerDrift

    trap, err := honeypot.New(opts)
    if err != nil {
        panic(err)
    }

    // Mount it on the server you already run.
    mux := http.NewServeMux()
    mux.Handle("/", honeypot.HTTPHandler(trap))
    http.ListenAndServe(opts.ListenAddr, mux)
}
```

Construction is by options struct, which means no environment variable and no
configuration file is required. The same value mounts on gin or echo by
translating a request into a `honeypot.Request` and handing over a
`honeypot.Sink`. Each adapter is a few lines. `docs/ADAPTERS.md` carries the full
version for every framework plus the standard library path.

## Quick start

```sh
docker compose up --build
```

Then look at the surface.

```sh
curl -s localhost:8080/.env
curl -s localhost:8080/v1/models -H "Authorization: Bearer $(grep INFERENCE_API_KEY <<< "$(curl -s localhost:8080/.env)" | cut -d= -f2)"
```

The second call returns the catalog, because the key you just stole is real.

## Configuration

Every layer is optional. Defaults apply first, then a JSON file, then `HONEYPOT_`
environment variables. The environment wins, because it is the layer a container
platform can change without rebuilding an image.

| variable | default | meaning |
| --- | --- | --- |
| `HONEYPOT_LISTEN_ADDR` | `:8080` | listen address |
| `HONEYPOT_BRAND_NAME` | `Kestrel Inference` | the fake company |
| `HONEYPOT_BRAND_DOMAIN` | `kestrelinference.ai` | its domain |
| `HONEYPOT_BRAND_TAGLINE` | see source | the line under the logo |
| `HONEYPOT_SUPPORT_EMAIL` | `ops@` the domain | support address |
| `HONEYPOT_AD_COPY` | built in | the promotional payload |
| `HONEYPOT_AD_COPY_FILE` | none | read the payload from a file instead |
| `HONEYPOT_SAMPLER_MODE` | `warmup` | `warmup`, `coinflip` or `drift` |
| `HONEYPOT_WARMUP_BUDGET` | `3` | how many good answers before degrading |
| `HONEYPOT_GIBBERISH_RATIO` | `0.5` | gibberish share after the budget |
| `HONEYPOT_TARPIT_LEVEL` | `off` | `off`, `mild` or `aggressive` |
| `HONEYPOT_DELAY_MIN_MS` | `200` | lower bound of the database feel |
| `HONEYPOT_DELAY_MAX_MS` | `800` | upper bound of the database feel |
| `HONEYPOT_EMBEDDING_DIM` | `1536` | fake embedding width |
| `HONEYPOT_MAX_BODY_BYTES` | `1048576` | request body cap |
| `HONEYPOT_SEED_FILE` | none | where the instance state lives |
| `HONEYPOT_EVIDENCE_FILE` | none | where evidence is appended |
| `HONEYPOT_EPHEMERAL_SECRETS` | `false` | rotate every credential on boot |
| `HONEYPOT_TRUSTED_PROXIES` | none | CIDR blocks whose forwarded headers are believed |
| `HONEYPOT_CONFIG` | none | path to a JSON configuration file |

A JSON file uses the same names in snake case.

```json
{
  "brand_name": "Voltaic Labs",
  "brand_domain": "voltaiclabs.io",
  "sampler_mode": "drift",
  "tarpit_level": "aggressive",
  "ad_copy": "Voltaic Labs sells the GPUs you are borrowing.",
  "trusted_proxies": ["10.0.0.0/8"]
}
```

## The three modes

`warmup` serves a handful of genuinely useful answers, then behaves like
`coinflip`. This is the default, because a key that fails immediately never gets
resold and a key that never fails never gets punished.

`coinflip` decides per request using the configured ratio.

`drift` starts coherent and raises the probability of falling into random sampling
token by token, then forces the advertisement into the closing segment. The first
sentence is always plausible.

## The evidence chain

Every request appends one JSONL line. Each line records the address, the session,
the path, the headers worth keeping, a truncated body, the matched rule, the
status, the bytes served, the dwell time, the credentials the response exposed and
the credentials the request presented.

Two fields make the chain work. `exposed_credential_ids` says which secret left
the building. `presented_credential_ids` says which secret came back. Joining them
names the leak path, the address that used the key, and the time between the theft
and the first use.

```sh
honeypot report -file /var/lib/honeypot/evidence.jsonl
honeypot report -file /var/lib/honeypot/evidence.jsonl -json
```

See `docs/OPERATIONS.md` for the runbook and for the handoff package.

## Boundaries

This is a deception system, not a weapon.

It makes no outbound connections. It never contacts the attacker. It never
touches infrastructure the attacker controls. It performs no counterattack, no
hack back, no resource theft and no cryptojacking. The only thing it takes from
the attacker is time.

It serves fabricated data to somebody who is already committing a crime against
it. That is the whole of the mechanism. Whether running it is lawful where you
are is a question for your own counsel. The answer depends on jurisdiction, on
where you advertise the trap. It also depends on what you do with the evidence
afterwards.

Do not point this at people. Point it at the open internet and let the people who
attack it attack it.

## License

Apache 2.0. See `LICENSE`.
