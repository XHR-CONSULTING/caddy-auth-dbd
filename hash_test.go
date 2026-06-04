package caddyauthdbd

import (
	"errors"
	"testing"
)

// Reference vectors generated with external tools:
//
//	openssl passwd -apr1 -salt 1qe69tjh test  -> $apr1$1qe69tjh$mHVFxPXKeh3EbgLys99n71
//	htpasswd -bnm testuser test               -> $apr1$t02UX1Up$ZALvgRY6DMh8tepsLnJcd1
const (
	apr1OpenSSL  = "$apr1$1qe69tjh$mHVFxPXKeh3EbgLys99n71"
	apr1Htpasswd = "$apr1$t02UX1Up$ZALvgRY6DMh8tepsLnJcd1"
)

func TestAPR1Crypt_MatchesReference(t *testing.T) {
	got := apr1Crypt("test", "1qe69tjh")
	if got != apr1OpenSSL {
		t.Fatalf("apr1Crypt = %q, want %q", got, apr1OpenSSL)
	}
}

func TestVerifyPassword_APR1(t *testing.T) {
	for _, h := range []string{apr1OpenSSL, apr1Htpasswd} {
		if err := verifyPassword([]byte(h), "test"); err != nil {
			t.Errorf("verifyPassword(%q, correct) = %v, want nil", h, err)
		}
		if err := verifyPassword([]byte(h), "wrong"); !errors.Is(err, errMismatch) {
			t.Errorf("verifyPassword(%q, wrong) = %v, want errMismatch", h, err)
		}
	}
}

func TestVerifyPassword_APR1Malformed(t *testing.T) {
	// Has the apr1 marker but no checksum section: a data problem, not a
	// mismatch — must NOT be reported as errMismatch.
	err := verifyPassword([]byte("$apr1$saltonly"), "whatever")
	if err == nil || errors.Is(err, errMismatch) {
		t.Errorf("malformed apr1: got %v, want a non-mismatch error", err)
	}
}

func TestVerifyPassword_Unsupported(t *testing.T) {
	// Plaintext / unknown scheme must be rejected as unsupported, not matched.
	for _, h := range []string{"plaintext", "$5$sha256crypt$xxxx", ""} {
		err := verifyPassword([]byte(h), "plaintext")
		if err == nil {
			t.Errorf("verifyPassword(%q) = nil, want unsupported-format error", h)
		}
		if errors.Is(err, errMismatch) {
			t.Errorf("verifyPassword(%q) reported mismatch, want unsupported-format error", h)
		}
	}
}

func TestHashPrefix(t *testing.T) {
	cases := map[string]string{
		"$apr1$1qe69tjh$mHVFxPXKeh3EbgLys99n71": "$apr1$",
		"$2a$14$abcdefg":                        "$2a$",
		"plaintext":                             "(not-hashed)",
		"":                                      "(empty)",
	}
	for in, want := range cases {
		if got := hashPrefix([]byte(in)); got != want {
			t.Errorf("hashPrefix(%q) = %q, want %q", in, got, want)
		}
	}
}
