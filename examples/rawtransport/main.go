// Command rawtransport mounts the honeypot on a transport that is not net/http.
//
// This is the proof that the core is framework agnostic. There is no net/http
// import anywhere in this file, no gin, no echo, no chi. It is a plain TCP
// listener that parses a request line and some headers by hand, then hands a
// honeypot.Request to the runtime and lets the runtime write through a sink this
// file implements in about forty lines.
//
// The point is not that you should serve a honeypot this way. The point is that
// you can, which means the same core drops into whatever you already run.
//
//	go run ./examples/rawtransport -addr 127.0.0.1:9090
//	curl -s http://127.0.0.1:9090/.env
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"major666/honeypot"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:9090", "address to listen on")
	flag.Parse()

	opts := honeypot.DefaultOptions()
	// The delay exists to make the box feel like a live database. It is turned
	// off here so the example responds promptly to curl.
	opts.DelayMin = 0
	opts.DelayMax = 0
	opts.EvidenceWriter = os.Stdout

	trap, err := honeypot.New(opts)
	if err != nil {
		log.Fatalf("build honeypot: %v", err)
	}

	listener, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatalf("listen on %s: %v", *addr, err)
	}
	defer listener.Close()

	fmt.Printf("rawtransport listening on %s\n", listener.Addr())
	fmt.Printf("the brand is %s at %s\n", trap.Brand.Name, trap.Brand.Domain)

	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Printf("accept: %v", err)
			return
		}
		go serve(conn, trap)
	}
}

// serve handles one connection.
func serve(conn net.Conn, trap *honeypot.Runtime) {
	defer conn.Close()

	// A real client is given a moment to send its request, then the connection
	// is dropped. Without this a port scanner could hold sockets open forever.
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))

	reader := bufio.NewReader(conn)
	req, err := parseRequest(reader, conn.RemoteAddr())
	if err != nil {
		if err != io.EOF {
			log.Printf("parse from %s: %v", conn.RemoteAddr(), err)
		}
		return
	}

	sink := &connSink{w: bufio.NewWriter(conn)}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := trap.Handle(ctx, req, sink); err != nil {
		// The runtime already wrote whatever the handler produced. An error here
		// means the handler failed before it could respond, so fall back to a
		// plain 500 in the same shape a real server would.
		if !sink.wroteHeader {
			sink.SetHeader("Content-Type", "text/plain; charset=utf-8")
			sink.WriteHeader(500)
			_, _ = sink.Write([]byte("internal server error\n"))
		}
	}

	if err := sink.Flush(); err != nil {
		log.Printf("flush to %s: %v", conn.RemoteAddr(), err)
	}
}

// parseRequest reads a request line, the headers, and a body of Content-Length
// bytes. It is deliberately small, because it only has to be good enough to
// demonstrate the boundary.
func parseRequest(reader *bufio.Reader, remote net.Addr) (*honeypot.Request, error) {
	line, err := reader.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return nil, io.EOF
	}

	fields := strings.Fields(line)
	if len(fields) < 2 {
		return nil, fmt.Errorf("malformed request line %q", line)
	}
	method := fields[0]
	target := fields[1]

	path := target
	rawQuery := ""
	if idx := strings.IndexByte(target, '?'); idx >= 0 {
		path = target[:idx]
		rawQuery = target[idx+1:]
	}

	headers := make(map[string][]string, 8)
	contentLength := 0

	for {
		headerLine, err := reader.ReadString('\n')
		if err != nil {
			return nil, err
		}
		headerLine = strings.TrimRight(headerLine, "\r\n")
		if headerLine == "" {
			break
		}
		key, value, ok := strings.Cut(headerLine, ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		headers[key] = append(headers[key], value)
		if strings.EqualFold(key, "Content-Length") {
			if parsed, err := strconv.Atoi(value); err == nil && parsed > 0 {
				contentLength = parsed
			}
		}
	}

	// Cap the body so one hostile client cannot exhaust memory.
	const maxBody = 1 << 20
	if contentLength > maxBody {
		contentLength = maxBody
	}

	var body []byte
	if contentLength > 0 {
		body = make([]byte, contentLength)
		if _, err := io.ReadFull(reader, body); err != nil {
			return nil, fmt.Errorf("read body: %w", err)
		}
	}

	remoteIP := ""
	if host, _, err := net.SplitHostPort(remote.String()); err == nil {
		remoteIP = host
	} else {
		remoteIP = remote.String()
	}

	return honeypot.NewRequest(method, path, rawQuery, headers, body, remoteIP), nil
}

// connSink is a honeypot.Sink over a TCP connection. This is the whole adapter
// surface. Anything that can write bytes can implement it.
type connSink struct {
	w           *bufio.Writer
	status      int
	headers     []string
	wroteHeader bool
}

// SetHeader records a header until the status line is written.
func (s *connSink) SetHeader(key, value string) {
	s.headers = append(s.headers, key+": "+value)
}

// WriteHeader emits the status line and every recorded header.
func (s *connSink) WriteHeader(status int) {
	if s.wroteHeader {
		return
	}
	s.wroteHeader = true
	s.status = status

	fmt.Fprintf(s.w, "HTTP/1.1 %d %s\r\n", status, statusText(status))
	for _, header := range s.headers {
		fmt.Fprintf(s.w, "%s\r\n", header)
	}
	fmt.Fprint(s.w, "\r\n")
}

// Write emits the body, committing a 200 first if nothing has been written.
func (s *connSink) Write(p []byte) (int, error) {
	if !s.wroteHeader {
		s.WriteHeader(200)
	}
	return s.w.Write(p)
}

// Flush pushes buffered bytes to the client.
func (s *connSink) Flush() error { return s.w.Flush() }

// statusText returns a reason phrase for the status codes this example can
// produce.
func statusText(status int) string {
	switch status {
	case 200:
		return "OK"
	case 201:
		return "Created"
	case 400:
		return "Bad Request"
	case 401:
		return "Unauthorized"
	case 403:
		return "Forbidden"
	case 404:
		return "Not Found"
	case 418:
		return "I'm a teapot"
	case 500:
		return "Internal Server Error"
	case 503:
		return "Service Unavailable"
	default:
		return "Status"
	}
}
