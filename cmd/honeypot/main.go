// Command honeypot runs the deception server.
//
// This file is deliberately thin. It parses flags, loads configuration, opens
// the evidence sink, and hands the rest to internal/assemble. There is no
// business logic here, because the same functionality has to be reachable as a
// library by anyone who would rather embed the honeypot in their own process.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"major666/internal/adapters/nethttp"
	"major666/internal/assemble"
	"major666/internal/config"
	"major666/internal/evidence"
	"major666/internal/report"
	"major666/internal/secrets/seedfile"
)

// version is stamped at build time when a release is cut.
var version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "serve":
		err = runServe(os.Args[2:])
	case "report":
		err = runReport(os.Args[2:])
	case "health":
		err = runHealth(os.Args[2:])
	case "version", "-version", "--version":
		fmt.Printf("major666 honeypot %s\n", version)
	case "help", "-h", "--help":
		usage()
	default:
		usage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "honeypot: %v\n", err)
		os.Exit(1)
	}
}

// usage prints the command list.
func usage() {
	fmt.Fprint(os.Stderr, `major666 honeypot

usage
  honeypot serve   [-config path]
  honeypot report  [-file path] [-json]
  honeypot health  [-addr address]
  honeypot version

configuration comes from defaults, then a JSON file, then HONEYPOT_ variables.
`)
}

// runServe starts the server and waits for a shutdown signal.
func runServe(args []string) error {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	configPath := flags.String("config", "", "path to a JSON configuration file")
	if err := flags.Parse(args); err != nil {
		return err
	}

	path := *configPath
	if path == "" {
		path = os.Getenv("HONEYPOT_CONFIG")
	}

	opts, err := config.Compose(os.Getenv, path, os.ReadFile)
	if err != nil {
		return err
	}

	// The seed file is what makes a stolen key keep working across a restart.
	if opts.SeedFile != "" && !opts.EphemeralSecrets {
		source, err := seedfile.New(opts.SeedFile)
		if err != nil {
			return err
		}
		opts.SeedSource = source
	}

	// The evidence sink must never be the reason the honeypot refuses to start.
	// A container that crash loops collects nothing at all, which is a worse
	// outcome than collecting to standard output only. The file is therefore
	// best effort, and a failure to open it is reported and survived.
	var closers []io.Closer
	if opts.EvidenceFile != "" {
		file, err := openEvidence(opts.EvidenceFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "honeypot: evidence file unavailable, continuing with standard output only: %v\n", err)
			opts.EvidenceWriter = os.Stdout
		} else {
			closers = append(closers, file)
			opts.EvidenceWriter = io.MultiWriter(os.Stdout, file)
		}
	} else {
		opts.EvidenceWriter = os.Stdout
	}
	defer func() {
		for _, closer := range closers {
			_ = closer.Close()
		}
	}()

	runtime, err := assemble.New(opts)
	if err != nil {
		return err
	}

	server := &http.Server{
		Addr:    opts.ListenAddr,
		Handler: nethttp.New(runtime).WithMaxBody(int64(opts.MaxBodyBytes)),
		// There is no write timeout on purpose. Streaming responses and the
		// tarpit hold connections open for as long as the attacker is willing to
		// wait, and a write deadline would end them early.
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	serveErr := make(chan error, 1)
	go func() {
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErr <- err
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)

	select {
	case err := <-serveErr:
		return err
	case <-stop:
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return server.Shutdown(ctx)
}

// runReport reads an evidence file and prints a summary.
func runReport(args []string) error {
	flags := flag.NewFlagSet("report", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	file := flags.String("file", "", "evidence file to read")
	asJSON := flags.Bool("json", false, "emit JSON instead of text")
	if err := flags.Parse(args); err != nil {
		return err
	}

	path := *file
	if path == "" {
		path = os.Getenv("HONEYPOT_EVIDENCE_FILE")
	}
	if path == "" {
		return errors.New("no evidence file given, pass -file or set HONEYPOT_EVIDENCE_FILE")
	}

	records, err := readRecords(path)
	if err != nil {
		return err
	}

	summary := report.Build(records)
	if *asJSON {
		encoded, err := summary.JSON()
		if err != nil {
			return err
		}
		fmt.Println(string(encoded))
		return nil
	}
	fmt.Print(summary.Text())
	return nil
}

// openEvidence opens the evidence file for appending, creating the directory if
// the volume was mounted without one. It exists so a permissions problem becomes
// a warning rather than a crash loop.
func openEvidence(path string) (*os.File, error) {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create evidence directory %s: %w", dir, err)
		}
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	return file, nil
}

// readRecords parses a JSONL evidence file.
func readRecords(path string) ([]evidence.Record, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open evidence: %w", err)
	}
	defer file.Close()

	records := make([]evidence.Record, 0, 256)
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)

	line := 0
	for scanner.Scan() {
		line++
		text := strings.TrimSpace(scanner.Text())
		if text == "" {
			continue
		}
		var record evidence.Record
		if err := json.Unmarshal([]byte(text), &record); err != nil {
			return nil, fmt.Errorf("evidence line %d is not valid JSON: %w", line, err)
		}
		records = append(records, record)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read evidence: %w", err)
	}
	return records, nil
}

// runHealth probes the local health endpoint. The container healthcheck uses it,
// because the distroless image has no shell and no curl.
func runHealth(args []string) error {
	flags := flag.NewFlagSet("health", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	addr := flags.String("addr", "", "address to probe")
	if err := flags.Parse(args); err != nil {
		return err
	}

	target := *addr
	if target == "" {
		target = os.Getenv("HONEYPOT_LISTEN_ADDR")
	}
	if target == "" {
		target = ":8080"
	}

	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return fmt.Errorf("parse listen address %q: %w", target, err)
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}

	url := fmt.Sprintf("http://%s/healthz", net.JoinHostPort(host, port))
	client := &http.Client{Timeout: 2 * time.Second}
	response, err := client.Get(url)
	if err != nil {
		return fmt.Errorf("health probe failed: %w", err)
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("health probe returned %d", response.StatusCode)
	}
	return nil
}
