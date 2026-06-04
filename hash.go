package caddyauthdbd

import (
	"bytes"
	"crypto/md5"
	"crypto/subtle"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

// errMismatch reports that the supplied password did not match an otherwise
// well-formed stored hash (an ordinary failed login, not a misconfiguration).
var errMismatch = errors.New("password does not match")

// verifyPassword checks password against a stored hash, dispatching on the
// hash's identifier prefix. Supported formats:
//
//   - bcrypt:      $2a$ / $2b$ / $2y$ ...   (recommended)
//   - Apache apr1: $apr1$salt$...           (htpasswd's MD5 default; legacy)
//
// It returns nil on a match, errMismatch on a well-formed hash that simply does
// not match, or another error if the stored value is malformed or its format is
// unsupported (a data/config problem worth surfacing).
func verifyPassword(hash []byte, password string) error {
	switch {
	case bytes.HasPrefix(hash, []byte("$apr1$")):
		return verifyAPR1(hash, password)

	case bytes.HasPrefix(hash, []byte("$2")):
		err := bcrypt.CompareHashAndPassword(hash, []byte(password))
		if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
			return errMismatch
		}
		return err // nil on success, or a malformed-hash error

	default:
		return fmt.Errorf("unsupported password hash format")
	}
}

// verifyAPR1 verifies a password against an Apache apr1 ($apr1$) MD5 hash.
func verifyAPR1(hash []byte, password string) error {
	// Format: $apr1$<salt>$<checksum>
	parts := strings.SplitN(string(hash), "$", 4)
	if len(parts) != 4 || parts[1] != "apr1" || parts[3] == "" {
		return fmt.Errorf("malformed apr1 hash")
	}
	salt := parts[2]
	if len(salt) > 8 { // Apache uses at most 8 salt characters
		salt = salt[:8]
	}
	computed := apr1Crypt(password, salt)
	// Constant-time compare of the full "$apr1$salt$checksum" strings.
	if subtle.ConstantTimeCompare([]byte(computed), hash) == 1 {
		return nil
	}
	return errMismatch
}

// itoa64 is the non-standard base64 alphabet used by crypt(3)-family hashes.
const itoa64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// apr1Crypt implements Apache's apr_md5_crypt: identical to FreeBSD md5crypt
// except for the "$apr1$" magic. It returns the full "$apr1$<salt>$<checksum>"
// string so callers can compare against the stored value directly.
func apr1Crypt(password, salt string) string {
	const magic = "$apr1$"
	pw := []byte(password)
	s := []byte(salt)

	d := md5.New()
	d.Write(pw)
	d.Write([]byte(magic))
	d.Write(s)

	// alt = md5(password + salt + password)
	alt := md5.New()
	alt.Write(pw)
	alt.Write(s)
	alt.Write(pw)
	altSum := alt.Sum(nil)

	// Add altSum, one md5 block (16 bytes) at a time, for len(password) bytes.
	for i := len(pw); i > 0; i -= 16 {
		n := i
		if n > 16 {
			n = 16
		}
		d.Write(altSum[:n])
	}

	// Then, for each bit of len(password) from the top: add a NUL byte if the
	// bit is set, otherwise the first byte of the password.
	for i := len(pw); i != 0; i >>= 1 {
		if i&1 == 1 {
			d.Write([]byte{0})
		} else {
			d.Write([]byte{pw[0]})
		}
	}

	final := d.Sum(nil)

	// 1000 rounds of strengthening.
	for i := 0; i < 1000; i++ {
		c := md5.New()
		if i&1 == 1 {
			c.Write(pw)
		} else {
			c.Write(final)
		}
		if i%3 != 0 {
			c.Write(s)
		}
		if i%7 != 0 {
			c.Write(pw)
		}
		if i&1 == 1 {
			c.Write(final)
		} else {
			c.Write(pw)
		}
		final = c.Sum(nil)
	}

	// Custom base64 encoding with crypt's byte interleaving.
	var b strings.Builder
	b.WriteString(magic)
	b.WriteString(salt)
	b.WriteByte('$')
	b.WriteString(to64(uint32(final[0])<<16|uint32(final[6])<<8|uint32(final[12]), 4))
	b.WriteString(to64(uint32(final[1])<<16|uint32(final[7])<<8|uint32(final[13]), 4))
	b.WriteString(to64(uint32(final[2])<<16|uint32(final[8])<<8|uint32(final[14]), 4))
	b.WriteString(to64(uint32(final[3])<<16|uint32(final[9])<<8|uint32(final[15]), 4))
	b.WriteString(to64(uint32(final[4])<<16|uint32(final[10])<<8|uint32(final[5]), 4))
	b.WriteString(to64(uint32(final[11]), 2))
	return b.String()
}

// to64 encodes the low 6*n bits of v using the itoa64 alphabet, least
// significant group first.
func to64(v uint32, n int) string {
	var b strings.Builder
	for ; n > 0; n-- {
		b.WriteByte(itoa64[v&0x3f])
		v >>= 6
	}
	return b.String()
}
