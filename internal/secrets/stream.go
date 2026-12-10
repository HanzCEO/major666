package secrets

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"io"
)

// stream is a deterministic byte stream derived from a seed and a label.
//
// Two properties matter. It is reproducible, so the same seed always yields the
// same credential set and a restart cannot silently rotate every secret an
// attacker already stole. And it is not a plain hash chain, because the output
// is expanded with HMAC over a counter, so reading more bytes never reveals the
// seed.
//
// Read always fills the buffer completely, which matters because RSA key
// generation is very sensitive to short reads.
type stream struct {
	key []byte
	buf []byte
	ctr uint64
}

// newStream derives an independent stream for one purpose. Different labels
// produce unrelated streams from the same seed, so generating the RSA key never
// shifts the bytes used for the string secrets.
func newStream(seed []byte, label string) *stream {
	mac := hmac.New(sha256.New, seed)
	_, _ = mac.Write([]byte(label))
	return &stream{key: mac.Sum(nil)}
}

// Read fills p from the stream.
func (s *stream) Read(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		if len(s.buf) == 0 {
			mac := hmac.New(sha256.New, s.key)
			var counter [8]byte
			binary.BigEndian.PutUint64(counter[:], s.ctr)
			_, _ = mac.Write(counter[:])
			s.buf = mac.Sum(nil)
			s.ctr++
		}
		copied := copy(p, s.buf)
		s.buf = s.buf[copied:]
		p = p[copied:]
		written += copied
	}
	return written, nil
}

// nextBytes reads exactly n bytes.
func (s *stream) nextBytes(n int) []byte {
	out := make([]byte, n)
	_, _ = io.ReadFull(s, out)
	return out
}
