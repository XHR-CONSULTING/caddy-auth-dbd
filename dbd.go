// Package caddyauthdbd provides an HTTP Basic Authentication provider for Caddy
// that validates credentials against a SQL database, similar to Apache's
// mod_authn_dbd. A configurable query looks up the bcrypt password hash for the
// supplied username, and the password is verified with constant-time bcrypt
// comparison.
package caddyauthdbd

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/caddyauth"
	"go.uber.org/zap"
	"golang.org/x/crypto/bcrypt"

	// Database drivers are registered for use via database/sql.
	_ "github.com/go-sql-driver/mysql"
	_ "github.com/lib/pq"
)

func init() {
	caddy.RegisterModule(DBD{})
}

// DBD is an HTTP Basic Authentication provider backed by a SQL database query.
//
// It implements the caddyauth.Authenticator interface and is registered as
// `http.authentication.providers.dbd`.
type DBD struct {
	// Driver is the database/sql driver name. Supported: "postgres", "mysql".
	Driver string `json:"driver,omitempty"`

	// DSN is the data source name (connection string) for the database.
	//
	//   postgres: "postgres://user:pass@host:5432/dbname?sslmode=disable"
	//   mysql:    "user:pass@tcp(host:3306)/dbname"
	DSN string `json:"dsn,omitempty"`

	// Query is the SQL statement used to fetch the stored bcrypt hash for a
	// user. It must accept exactly one positional parameter (the username) and
	// return exactly one column (the bcrypt hash). Use the placeholder syntax
	// of your driver:
	//
	//   postgres: "SELECT password FROM users WHERE username = $1"
	//   mysql:    "SELECT password FROM users WHERE username = ?"
	Query string `json:"query,omitempty"`

	// Realm is the authentication realm presented in the WWW-Authenticate
	// header. Defaults to "restricted".
	Realm string `json:"realm,omitempty"`

	// MaxOpenConnections sets the maximum number of open connections to the
	// database. 0 (default) means unlimited.
	MaxOpenConnections int `json:"max_open_connections,omitempty"`

	// MaxIdleConnections sets the maximum number of idle connections in the
	// pool. A value < 0 disables idle connections. 0 uses the database/sql
	// default (2).
	MaxIdleConnections int `json:"max_idle_connections,omitempty"`

	// ConnMaxLifetime is the maximum amount of time a connection may be reused.
	// 0 (default) means connections are reused forever.
	ConnMaxLifetime caddy.Duration `json:"conn_max_lifetime,omitempty"`

	// QueryTimeout bounds the time a single credential lookup query may take.
	// Defaults to 5s. Set to a negative value to disable the timeout.
	QueryTimeout caddy.Duration `json:"query_timeout,omitempty"`

	db     *sql.DB
	logger *zap.Logger
}

// CaddyModule returns the Caddy module information.
func (DBD) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.authentication.providers.dbd",
		New: func() caddy.Module { return new(DBD) },
	}
}

// Provision sets up the module, opening the database connection pool and
// validating configuration.
func (d *DBD) Provision(ctx caddy.Context) error {
	d.logger = ctx.Logger()

	switch d.Driver {
	case "postgres", "mysql":
	case "":
		return errors.New("dbd: driver is required (postgres or mysql)")
	default:
		return fmt.Errorf("dbd: unsupported driver %q (supported: postgres, mysql)", d.Driver)
	}
	if d.DSN == "" {
		return errors.New("dbd: dsn is required")
	}
	if strings.TrimSpace(d.Query) == "" {
		return errors.New("dbd: query is required")
	}
	if d.Realm == "" {
		d.Realm = "restricted"
	}
	if d.QueryTimeout == 0 {
		d.QueryTimeout = caddy.Duration(5 * time.Second)
	}

	db, err := sql.Open(d.Driver, d.DSN)
	if err != nil {
		return fmt.Errorf("dbd: opening database: %w", err)
	}
	db.SetMaxOpenConns(d.MaxOpenConnections)
	db.SetMaxIdleConns(d.MaxIdleConnections)
	db.SetConnMaxLifetime(time.Duration(d.ConnMaxLifetime))

	// Verify connectivity up front so misconfiguration fails fast at load time.
	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		_ = db.Close()
		return fmt.Errorf("dbd: connecting to database: %w", err)
	}

	d.db = db
	d.logger.Info("dbd auth provider ready",
		zap.String("driver", d.Driver),
		zap.String("realm", d.Realm),
		zap.Duration("query_timeout", time.Duration(d.QueryTimeout)))
	d.logger.Debug("dbd configured query", zap.String("query", d.Query))
	return nil
}

// Cleanup closes the database connection pool.
func (d *DBD) Cleanup() error {
	if d.db != nil {
		return d.db.Close()
	}
	return nil
}

// Authenticate validates the request's HTTP Basic credentials against the
// database. On failure it sets the WWW-Authenticate header so clients are
// prompted for credentials.
func (d *DBD) Authenticate(w http.ResponseWriter, r *http.Request) (caddyauth.User, bool, error) {
	username, password, ok := parseBasicAuth(r.Header.Get("Authorization"))
	if !ok {
		// Not an error: the client simply hasn't sent (valid) credentials yet.
		// Logged at debug so a flood of anonymous requests doesn't spam logs.
		d.logger.Debug("no usable basic auth credentials in request",
			zap.String("remote_addr", r.RemoteAddr),
			zap.Bool("authorization_header_present", r.Header.Get("Authorization") != ""))
		return d.challenge(w)
	}

	start := time.Now()
	hash, err := d.lookupHash(r.Context(), username)
	elapsed := time.Since(start)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		// Unknown user. Run a dummy bcrypt comparison to keep timing roughly
		// constant between unknown users and wrong passwords, then reject.
		d.logger.Debug("no row returned for user; rejecting",
			zap.String("username", username), zap.Duration("query_duration", elapsed))
		_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(password))
		return d.challenge(w)
	case err != nil:
		// A real database error is not an authentication decision; surface it
		// so Caddy returns 500 rather than silently denying access.
		d.logger.Error("dbd: credential lookup failed",
			zap.String("username", username),
			zap.Duration("query_duration", elapsed),
			zap.Error(err))
		return caddyauth.User{}, false, err
	}

	d.logger.Debug("credential row fetched",
		zap.String("username", username),
		zap.Duration("query_duration", elapsed),
		zap.Int("stored_hash_len", len(hash)))

	if len(hash) == 0 {
		// Account exists but has no usable password (e.g. disabled).
		d.logger.Debug("stored hash is empty; rejecting", zap.String("username", username))
		return d.challenge(w)
	}

	if err := verifyPassword(hash, password); err != nil {
		if errors.Is(err, errMismatch) {
			// Ordinary wrong-password case.
			d.logger.Debug("password mismatch; rejecting", zap.String("username", username))
		} else {
			// The stored value isn't a supported/valid hash (wrong column,
			// plaintext password, CHAR() space-padding, truncated value,
			// unsupported scheme, ...). This is a configuration/data problem,
			// not a failed login, so it is logged at WARN even without debug.
			d.logger.Warn("stored value is not a supported/valid password hash; check the query and password column",
				zap.String("username", username),
				zap.Int("stored_hash_len", len(hash)),
				zap.String("stored_hash_prefix", hashPrefix(hash)),
				zap.Error(err))
		}
		return d.challenge(w)
	}

	d.logger.Debug("authentication succeeded", zap.String("username", username))
	return caddyauth.User{ID: username}, true, nil
}

// hashPrefix returns the crypt-style scheme identifier of a stored value (e.g.
// "$2a$" for bcrypt, "$apr1$" for Apache MD5) for diagnostics, without revealing
// the salt or hash body. A redacted descriptor is returned when the value isn't
// a recognizable "$scheme$..." hash.
func hashPrefix(hash []byte) string {
	if len(hash) == 0 {
		return "(empty)"
	}
	s := string(hash)
	if s[0] == '$' {
		if i := strings.IndexByte(s[1:], '$'); i >= 0 {
			return s[:i+2] // include the surrounding '$' markers, e.g. "$apr1$"
		}
	}
	return "(not-hashed)"
}

// lookupHash runs the configured query and returns the stored bcrypt hash for
// the given username. It returns sql.ErrNoRows if the user does not exist.
func (d *DBD) lookupHash(ctx context.Context, username string) ([]byte, error) {
	if to := time.Duration(d.QueryTimeout); to > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, to)
		defer cancel()
	}

	var hash []byte
	err := d.db.QueryRowContext(ctx, d.Query, username).Scan(&hash)
	if err != nil {
		return nil, err
	}
	return hash, nil
}

// challenge sets the WWW-Authenticate header and reports a failed (but
// non-error) authentication.
func (d *DBD) challenge(w http.ResponseWriter) (caddyauth.User, bool, error) {
	w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Basic realm=%q`, d.Realm))
	return caddyauth.User{}, false, nil
}

// parseBasicAuth parses an HTTP Basic Authorization header value. It mirrors
// net/http's logic but is reproduced here so the provider does not depend on a
// *http.Request beyond the header itself.
func parseBasicAuth(header string) (username, password string, ok bool) {
	const prefix = "Basic "
	if len(header) < len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return "", "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(header[len(prefix):])
	if err != nil {
		return "", "", false
	}
	creds := string(decoded)
	idx := strings.IndexByte(creds, ':')
	if idx < 0 {
		return "", "", false
	}
	return creds[:idx], creds[idx+1:], true
}

// dummyHash is a valid bcrypt hash used to equalize timing for unknown users.
// The value is never expected to match any real password.
var dummyHash = []byte("$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy")

// Interface guards.
var (
	_ caddy.Provisioner       = (*DBD)(nil)
	_ caddy.CleanerUpper      = (*DBD)(nil)
	_ caddyauth.Authenticator = (*DBD)(nil)
)
