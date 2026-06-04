# caddy-auth-dbd

An HTTP Basic Authentication provider for [Caddy](https://caddyserver.com/) v2
that validates credentials against a SQL database, in the spirit of Apache's
[`mod_authn_dbd`](https://httpd.apache.org/docs/current/mod/mod_authn_dbd.html).

A configurable SQL query looks up the stored **bcrypt** hash for the supplied
username, and the password is verified with a constant-time bcrypt comparison.

- Caddy module ID: `http.authentication.providers.dbd`
- Caddyfile directive: `dbd_auth`
- Supported drivers: **PostgreSQL** (`postgres`), **MySQL/MariaDB** (`mysql`)
- Password formats (auto-detected per row by prefix):
  - **bcrypt** — `$2a$` / `$2b$` / `$2y$…`, from `htpasswd -B`, `caddy
    hash-password`, or most bcrypt libraries. **Recommended.**
  - **Apache apr1** — `$apr1$…`, the MD5-based default of `htpasswd` and
    `openssl passwd -apr1`. Supported for compatibility with existing
    Apache/mod_authn_dbd tables; weak by modern standards — prefer bcrypt for
    new accounts. Both can coexist in the same column.

## Why

Caddy's built-in `basic_auth` keeps user accounts inline in the config. When
your users already live in a database — and you want to add, remove, or
re-password them without reloading Caddy — `dbd_auth` queries that database on
each authentication instead.

## Building

The module is not part of standard Caddy; build a custom binary with
[`xcaddy`](https://github.com/caddyserver/xcaddy):

```bash
xcaddy build --with github.com/xhr-consulting/caddy-auth-dbd
```

> Replace the module path with wherever you host this repository.

## Caddyfile usage

```caddyfile
example.com {
	dbd_auth /admin/* {
		driver postgres
		dsn   "postgres://app:secret@localhost:5432/app?sslmode=disable"
		query "SELECT password FROM users WHERE username = $1"
		realm "Admin Area"
	}

	root * /srv
	file_server
}
```

The leading `[<matcher>]` (here `/admin/*`) is optional; omit it to protect the
whole site.

### Directive options

| Option                  | Required | Description                                                                 |
|-------------------------|----------|-----------------------------------------------------------------------------|
| `driver`                | yes      | `postgres` or `mysql`.                                                       |
| `dsn`                   | yes      | Connection string for the chosen driver (see below).                        |
| `query`                 | yes      | SQL returning **one row, one column**: the bcrypt hash for the username.    |
| `realm`                 | no       | `WWW-Authenticate` realm. Default `restricted`.                             |
| `max_open_connections`  | no       | Max open DB connections. `0` = unlimited.                                    |
| `max_idle_connections`  | no       | Max idle connections. `0` = database/sql default (2).                        |
| `conn_max_lifetime`     | no       | Max connection reuse age, e.g. `1h`. `0` = forever.                          |
| `query_timeout`         | no       | Per-lookup timeout, e.g. `3s`. Default `5s`. Negative disables it.           |

### Query and placeholders

The query takes the **username** as its single positional parameter and must
return the stored bcrypt hash. Use your driver's placeholder syntax:

```sql
-- postgres
SELECT password FROM users WHERE username = $1
-- mysql
SELECT password FROM users WHERE username = ?
```

The username is always passed as a bound parameter, so it is never interpolated
into SQL — no injection risk from usernames.

If the query returns no row, or the returned hash is empty, authentication
fails. Restrict the query to active accounts as needed, e.g.
`... WHERE username = $1 AND enabled = true`.

### DSN examples

```
postgres   postgres://user:pass@host:5432/dbname?sslmode=disable
mysql      user:pass@tcp(host:3306)/dbname
```

## JSON config

The directive above adapts to this provider config under an `authentication`
handler:

```json
{
  "handler": "authentication",
  "providers": {
    "dbd": {
      "driver": "postgres",
      "dsn": "postgres://app:secret@localhost:5432/app?sslmode=disable",
      "query": "SELECT password FROM users WHERE username = $1",
      "realm": "Admin Area"
    }
  }
}
```

## Creating users

Store a hash, never plaintext. Generate a bcrypt hash with Caddy:

```bash
caddy hash-password --plaintext 's3cret'
# $2a$14$....
```

Or, for an Apache apr1 hash compatible with existing htpasswd tooling:

```bash
htpasswd -bnBC 12 "" 's3cret' | tr -d ':\n'   # bcrypt
openssl passwd -apr1 's3cret'                 # $apr1$....
```

Then insert it:

```sql
CREATE TABLE users (
    username TEXT PRIMARY KEY,
    password TEXT NOT NULL   -- bcrypt hash
);
INSERT INTO users (username, password) VALUES ('alice', '$2a$14$....');
```

## Security notes

- **Hashed passwords only.** bcrypt and Apache apr1 are supported; plaintext or
  bare fast-hash (MD5/SHA) columns are intentionally rejected. apr1 is accepted
  for legacy compatibility but is weak — prefer bcrypt.
- **Timing.** Unknown usernames trigger a dummy bcrypt comparison so the
  response time for "no such user" is similar to "wrong password".
- **DB errors vs. auth failures.** A genuine database error (connectivity,
  syntax) returns a `500`, not a silent `401`, so outages are not mistaken for
  bad credentials.
- **Connection up front.** The pool is opened and pinged at config load, so a
  bad DSN fails fast rather than on the first request.

## Troubleshooting

When auth "doesn't work in production", turn on debug logging and watch what the
provider decides on each request.

### Enable debug logs

In the Caddyfile global options block:

```caddyfile
{
	debug
}
```

or, to keep the rest at INFO and only raise this module, configure a log with
`level DEBUG`. Then read the logs where Caddy writes them — `journalctl -u caddy
-f`, `docker logs -f <container>`, or stderr.

### What the logs tell you

At startup you'll see one line confirming the provider loaded:

```
dbd auth provider ready   {"driver": "postgres", "realm": "...", "query_timeout": "5s"}
```

If that line never appears, the request isn't reaching this provider (matcher,
site address, or directive ordering). If Caddy fails to *start* with
`dbd: connecting to database: ...`, the DSN or network/credentials are wrong.

Per request, at DEBUG:

| Log message | Meaning / likely cause |
|---|---|
| `no usable basic auth credentials in request` | No/!malformed `Authorization: Basic` header. `authorization_header_present:false` ⇒ client never sent it (proxy stripping it? wrong scheme?). |
| `no row returned for user; rejecting` | The query returned 0 rows for that username — username mismatch, `WHERE enabled = true` filtering them out, wrong table/schema, or case sensitivity. |
| `credential row fetched` (`stored_hash_len`) | A row came back; `stored_hash_len` ≈ 60 for bcrypt, ≈ 37 for `$apr1$`. |
| `password mismatch; rejecting` | Row found, valid bcrypt hash, but the password didn't match. |
| `password does not match` vs the WARN below | — |

And independent of debug level, at **WARN**:

```
stored value is not a supported/valid password hash; check the query and password column
  {"username": "...", "stored_hash_len": 11, "stored_hash_prefix": "(not-hashed)"}
```

This is the most common production cause and it shows even without debug. It
means the column you selected doesn't contain a bcrypt or `$apr1$` hash. Usual
culprits (`stored_hash_prefix` tells you which scheme, if any, was detected):

- The query selects the **wrong column** (e.g. the username, an id, or a salt).
- Passwords are stored **plaintext** or with an unsupported scheme (`$1$`,
  `$5$`/`$6$` sha-crypt, PBKDF2, …).
- A `CHAR(60)` column **space-pads** the hash; store it in `VARCHAR`/`TEXT`, or
  `TRIM()` it in the query.
- The hash was **truncated** by a too-small column (`< 60` chars).

A genuine database error (bad SQL, lost connection, wrong placeholder style —
`$1` for postgres vs `?` for mysql) is logged at **ERROR** and returns HTTP 500,
so a `500` (not `401`) points at the query/connection rather than credentials.

### Quick checklist

1. `caddy validate --config Caddyfile` — config/adaptation errors.
2. Run the exact `query` against the DB by hand with a real username; confirm it
   returns one row, one column, ~60-char `$2…` hash.
3. Re-hash a known user with `caddy hash-password --plaintext 'test'` and `curl
   -u user:test https://host/protected -v` while tailing debug logs.

## Development

```bash
go test ./...        # unit tests (uses go-sqlmock, no real DB needed)
go vet ./...
```

## License

Apache-2.0. See [LICENSE](LICENSE).
