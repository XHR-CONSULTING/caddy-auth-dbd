package caddyauthdbd

import (
	"database/sql"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/caddyserver/caddy/v2"
	"go.uber.org/zap"
	"golang.org/x/crypto/bcrypt"
)

const testQuery = "SELECT password FROM users WHERE username = ?"

// newTestDBD wires a DBD provider to a sqlmock-backed *sql.DB.
func newTestDBD(t *testing.T) (*DBD, sqlmock.Sqlmock) {
	t.Helper()
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("creating sqlmock: %v", err)
	}
	d := &DBD{
		Query:        testQuery,
		Realm:        "test",
		QueryTimeout: caddy.Duration(time.Second),
		db:           db,
		logger:       zap.NewNop(),
	}
	t.Cleanup(func() { _ = db.Close() })
	return d, mock
}

func basicReq(user, pass string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	if user != "" || pass != "" {
		creds := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		r.Header.Set("Authorization", "Basic "+creds)
	}
	return r
}

func bcryptHash(t *testing.T, pw string) string {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("hashing: %v", err)
	}
	return string(h)
}

func TestAuthenticate_Success(t *testing.T) {
	d, mock := newTestDBD(t)
	hash := bcryptHash(t, "s3cret")
	mock.ExpectQuery("SELECT password").
		WithArgs("alice").
		WillReturnRows(sqlmock.NewRows([]string{"password"}).AddRow(hash))

	rec := httptest.NewRecorder()
	user, ok, err := d.Authenticate(rec, basicReq("alice", "s3cret"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !ok {
		t.Fatalf("expected authentication to succeed")
	}
	if user.ID != "alice" {
		t.Fatalf("expected user ID alice, got %q", user.ID)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("unmet expectations: %v", err)
	}
}

func TestAuthenticate_WrongPassword(t *testing.T) {
	d, mock := newTestDBD(t)
	hash := bcryptHash(t, "s3cret")
	mock.ExpectQuery("SELECT password").
		WithArgs("alice").
		WillReturnRows(sqlmock.NewRows([]string{"password"}).AddRow(hash))

	rec := httptest.NewRecorder()
	_, ok, err := d.Authenticate(rec, basicReq("alice", "wrong"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ok {
		t.Fatalf("expected authentication to fail")
	}
	if got := rec.Header().Get("WWW-Authenticate"); got == "" {
		t.Errorf("expected WWW-Authenticate challenge header, got none")
	}
}

func TestAuthenticate_MalformedHash(t *testing.T) {
	// Password column holds plaintext (or otherwise non-bcrypt) data — a common
	// misconfiguration. It must be rejected, not error, and not match.
	d, mock := newTestDBD(t)
	mock.ExpectQuery("SELECT password").
		WithArgs("alice").
		WillReturnRows(sqlmock.NewRows([]string{"password"}).AddRow("plaintextpw"))

	rec := httptest.NewRecorder()
	_, ok, err := d.Authenticate(rec, basicReq("alice", "plaintextpw"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ok {
		t.Fatalf("expected authentication to fail when stored value is not bcrypt")
	}
}

func TestAuthenticate_UnknownUser(t *testing.T) {
	d, mock := newTestDBD(t)
	mock.ExpectQuery("SELECT password").
		WithArgs("nobody").
		WillReturnError(sql.ErrNoRows)

	rec := httptest.NewRecorder()
	_, ok, err := d.Authenticate(rec, basicReq("nobody", "whatever"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ok {
		t.Fatalf("expected authentication to fail for unknown user")
	}
}

func TestAuthenticate_NoCredentials(t *testing.T) {
	d, _ := newTestDBD(t)
	rec := httptest.NewRecorder()
	_, ok, err := d.Authenticate(rec, basicReq("", ""))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ok {
		t.Fatalf("expected authentication to fail without credentials")
	}
	if got := rec.Header().Get("WWW-Authenticate"); got != `Basic realm="test"` {
		t.Errorf("unexpected challenge header: %q", got)
	}
}

func TestAuthenticate_DBError(t *testing.T) {
	d, mock := newTestDBD(t)
	mock.ExpectQuery("SELECT password").
		WithArgs("alice").
		WillReturnError(sql.ErrConnDone)

	rec := httptest.NewRecorder()
	_, ok, err := d.Authenticate(rec, basicReq("alice", "s3cret"))
	if err == nil {
		t.Fatalf("expected a database error to be returned")
	}
	if ok {
		t.Fatalf("expected authentication to fail on db error")
	}
}

func TestParseBasicAuth(t *testing.T) {
	cases := []struct {
		name, header       string
		wantUser, wantPass string
		wantOK             bool
	}{
		{"valid", "Basic " + base64.StdEncoding.EncodeToString([]byte("u:p")), "u", "p", true},
		{"colon in password", "Basic " + base64.StdEncoding.EncodeToString([]byte("u:p:q")), "u", "p:q", true},
		{"empty password", "Basic " + base64.StdEncoding.EncodeToString([]byte("u:")), "u", "", true},
		{"wrong scheme", "Bearer xyz", "", "", false},
		{"not base64", "Basic !!!", "", "", false},
		{"no colon", "Basic " + base64.StdEncoding.EncodeToString([]byte("nocolon")), "", "", false},
		{"empty", "", "", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u, p, ok := parseBasicAuth(tc.header)
			if ok != tc.wantOK || u != tc.wantUser || p != tc.wantPass {
				t.Errorf("parseBasicAuth(%q) = (%q, %q, %v), want (%q, %q, %v)",
					tc.header, u, p, ok, tc.wantUser, tc.wantPass, tc.wantOK)
			}
		})
	}
}
