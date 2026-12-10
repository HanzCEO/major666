package jwt_test

import (
	"strings"
	"testing"
	"time"

	"major666/internal/core/jwt"
)

var secret = []byte("a3f1c9d2b7e84f60a1c3e5d7b9f02a4c6e8d0f1a2b3c4d5e6f7a8b9c0d1e2f3a")

func TestSignAndVerifyRoundTrip(t *testing.T) {
	token, err := jwt.Sign(secret, jwt.Claims{"sub": "admin", "role": "owner"})
	if err != nil {
		t.Fatalf("Sign returned an error: %v", err)
	}
	if parts := strings.Split(token, "."); len(parts) != 3 {
		t.Fatalf("token has %d segments, want 3", len(parts))
	}

	claims, err := jwt.Verify(secret, token)
	if err != nil {
		t.Fatalf("Verify returned an error: %v", err)
	}
	if claims["sub"] != "admin" {
		t.Fatalf("sub = %v", claims["sub"])
	}
	if claims["role"] != "owner" {
		t.Fatalf("role = %v", claims["role"])
	}
}

func TestVerifyRejectsWrongSecret(t *testing.T) {
	token, err := jwt.Sign(secret, jwt.Claims{"sub": "admin"})
	if err != nil {
		t.Fatalf("Sign returned an error: %v", err)
	}
	if _, err := jwt.Verify([]byte("a different secret"), token); err == nil {
		t.Fatal("Verify accepted a token signed with another secret")
	}
}

func TestVerifyRejectsTamperedClaims(t *testing.T) {
	token, err := jwt.Sign(secret, jwt.Claims{"sub": "intern", "role": "read"})
	if err != nil {
		t.Fatalf("Sign returned an error: %v", err)
	}
	forged, err := jwt.Sign(secret, jwt.Claims{"sub": "intern", "role": "owner"})
	if err != nil {
		t.Fatalf("Sign returned an error: %v", err)
	}

	parts := strings.Split(token, ".")
	forgedParts := strings.Split(forged, ".")
	tampered := parts[0] + "." + forgedParts[1] + "." + parts[2]

	if _, err := jwt.Verify(secret, tampered); err == nil {
		t.Fatal("Verify accepted a tampered payload")
	}
}

func TestVerifyRejectsExpiredToken(t *testing.T) {
	past := time.Now().Add(-2 * time.Hour)
	token, err := jwt.SignSession(secret, "admin", "tnt_1", past, time.Minute)
	if err != nil {
		t.Fatalf("SignSession returned an error: %v", err)
	}
	if _, err := jwt.Verify(secret, token); err == nil {
		t.Fatal("Verify accepted an expired token")
	}
}

func TestVerifyRejectsMalformedTokens(t *testing.T) {
	cases := []string{
		"",
		"onlyonesegment",
		"two.segments",
		"a.b.c.d",
		"!!!.???.***",
	}
	for _, token := range cases {
		if _, err := jwt.Verify(secret, token); err == nil {
			t.Fatalf("Verify accepted %q", token)
		}
	}
}

func TestSignSessionClaims(t *testing.T) {
	now := time.Now()
	token, err := jwt.SignSession(secret, "admin@kestrelinference.ai", "tnt_abc", now, time.Hour)
	if err != nil {
		t.Fatalf("SignSession returned an error: %v", err)
	}
	claims, err := jwt.Verify(secret, token)
	if err != nil {
		t.Fatalf("Verify returned an error: %v", err)
	}
	if claims["sub"] != "admin@kestrelinference.ai" {
		t.Fatalf("sub = %v", claims["sub"])
	}
	if claims["tid"] != "tnt_abc" {
		t.Fatalf("tid = %v", claims["tid"])
	}
	if claims["iss"] != "kestrel-admin" {
		t.Fatalf("iss = %v", claims["iss"])
	}
	if claims["scope"] == "" {
		t.Fatal("scope claim is missing")
	}
}

func TestEmptySecretIsRejected(t *testing.T) {
	if _, err := jwt.Sign(nil, jwt.Claims{"sub": "x"}); err == nil {
		t.Fatal("Sign accepted an empty secret")
	}
	if _, err := jwt.Verify(nil, "a.b.c"); err == nil {
		t.Fatal("Verify accepted an empty secret")
	}
}
