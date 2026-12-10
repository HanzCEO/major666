# major666 honeypot
#
# Two stages. The build stage compiles a fully static binary, because the runtime
# image has no libc and no shell. The runtime stage is distroless nonroot, which
# means an attacker who somehow escapes the honeypot logic lands on a filesystem
# with nothing on it and a user with no privileges.
#
# The Go tag tracks the go directive in go.mod. Keep them in step.

FROM golang:1.27-alpine AS build

WORKDIR /src

# The honeypot has no external modules, so there is no dependency layer to cache
# and no go.sum to copy.
COPY go.mod ./
COPY . .

ENV CGO_ENABLED=0
ENV GOOS=linux

RUN go build -trimpath -ldflags="-s -w" -o /out/honeypot ./cmd/honeypot

# The state directory is created here so it can be copied into the runtime image
# with the right ownership. This matters for a named volume. Docker initialises a
# fresh volume from the image content at that path, ownership included, so a
# directory owned by nonroot here means the volume is writable by nonroot at
# runtime. Without it the nonroot user cannot create the evidence file and the
# container crash loops on the first boot.
RUN mkdir -p /out/state

FROM gcr.io/distroless/static-debian12:nonroot

LABEL org.opencontainers.image.title="major666 honeypot" \
      org.opencontainers.image.description="A deception honeypot that sells fake GPU inference and turns stolen keys into advertisements" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=build /out/honeypot /usr/local/bin/honeypot

# The state volume holds the instance seed and the evidence log. It is created
# with nonroot ownership so the volume inherits it.
COPY --from=build --chown=nonroot:nonroot /out/state /var/lib/honeypot
VOLUME ["/var/lib/honeypot"]

ENV HONEYPOT_LISTEN_ADDR=:8080 \
    HONEYPOT_SEED_FILE=/var/lib/honeypot/instance.json \
    HONEYPOT_EVIDENCE_FILE=/var/lib/honeypot/evidence.jsonl

EXPOSE 8080

USER nonroot:nonroot

# The health probe is the binary itself. There is no curl and no shell in this
# image, so the usual shell form healthcheck would fail on every run.
HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
    CMD ["/usr/local/bin/honeypot", "health"]

ENTRYPOINT ["/usr/local/bin/honeypot"]
CMD ["serve"]
