// Package jwt implements the small slice of JSON Web Token handling the
// honeypot needs: HS256 signing and verification.
//
// It exists for one specific trick. When an attacker lands a successful looking
// injection on the admin login, the honeypot issues a session token signed with
// the JWT secret that appears in the leaked .env file. The token therefore
// genuinely verifies against the leaked secret, so the attacker can decode it,
// confirm the signature, and conclude that the injection really worked and the
// leak really is live. Nothing about that belief is true, but every artefact
// they can check agrees with it.
//
// The package imports no HTTP and no framework.
package jwt

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Header is the fixed HS256 header.
type Header struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}

// Claims is the payload. Extra fields are allowed and preserved on verify.
type Claims map[string]any

// Sign produces a compact HS256 token for the given claims.
func Sign(secret []byte, claims Claims) (string, error) {
	if len(secret) == 0 {
		return "", fmt.Errorf("jwt: signing secret is empty")
	}
	headerJSON, err := json.Marshal(Header{Alg: "HS256", Typ: "JWT"})
	if err != nil {
		return "", fmt.Errorf("jwt: encode header: %w", err)
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("jwt: encode claims: %w", err)
	}

	signingInput := encodeSegment(headerJSON) + "." + encodeSegment(claimsJSON)
	signature := signBytes(secret, signingInput)
	return signingInput + "." + encodeSegment(signature), nil
}

// Verify checks the signature and returns the claims.
func Verify(secret []byte, token string) (Claims, error) {
	if len(secret) == 0 {
		return nil, fmt.Errorf("jwt: verification secret is empty")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("jwt: token has %d segments, want 3", len(parts))
	}

	signingInput := parts[0] + "." + parts[1]
	expected := signBytes(secret, signingInput)

	provided, err := decodeSegment(parts[2])
	if err != nil {
		return nil, fmt.Errorf("jwt: decode signature: %w", err)
	}
	if !hmac.Equal(expected, provided) {
		return nil, fmt.Errorf("jwt: signature does not match")
	}

	headerBytes, err := decodeSegment(parts[0])
	if err != nil {
		return nil, fmt.Errorf("jwt: decode header: %w", err)
	}
	var header Header
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, fmt.Errorf("jwt: parse header: %w", err)
	}
	if !strings.EqualFold(header.Alg, "HS256") {
		return nil, fmt.Errorf("jwt: unsupported algorithm %q", header.Alg)
	}

	claimsBytes, err := decodeSegment(parts[1])
	if err != nil {
		return nil, fmt.Errorf("jwt: decode claims: %w", err)
	}
	var claims Claims
	if err := json.Unmarshal(claimsBytes, &claims); err != nil {
		return nil, fmt.Errorf("jwt: parse claims: %w", err)
	}

	if exp, ok := claims["exp"]; ok {
		if expired(exp, time.Now()) {
			return nil, fmt.Errorf("jwt: token has expired")
		}
	}

	return claims, nil
}

// SignSession is a convenience wrapper for the admin console session token.
func SignSession(secret []byte, subject, tenant string, issuedAt time.Time, ttl time.Duration) (string, error) {
	claims := Claims{
		"sub":   subject,
		"iss":   "kestrel-admin",
		"aud":   "kestrel-console",
		"iat":   issuedAt.Unix(),
		"nbf":   issuedAt.Unix(),
		"exp":   issuedAt.Add(ttl).Unix(),
		"jti":   fmt.Sprintf("%d", issuedAt.UnixNano()),
		"scope": "admin:read admin:write billing:read",
		"tid":   tenant,
	}
	return Sign(secret, claims)
}

// expired reports whether an exp claim has passed.
func expired(value any, now time.Time) bool {
	switch typed := value.(type) {
	case float64:
		return now.Unix() > int64(typed)
	case int64:
		return now.Unix() > typed
	case json.Number:
		if parsed, err := typed.Int64(); err == nil {
			return now.Unix() > parsed
		}
	}
	return false
}

// signBytes computes the HS256 signature.
func signBytes(secret []byte, signingInput string) []byte {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(signingInput))
	return mac.Sum(nil)
}

// encodeSegment base64url encodes without padding, as JWT requires.
func encodeSegment(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

// decodeSegment reverses encodeSegment.
func decodeSegment(segment string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(segment)
}
