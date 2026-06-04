# caddy-auth-dbd

An HTTP Basic Authentication provider for [Caddy](https://caddyserver.com/) v2
that validates credentials against a SQL database, in the spirit of Apache's
[`mod_authn_dbd`](https://httpd.apache.org/docs/current/mod/mod_authn_dbd.html).

A configurable SQL query looks up the stored **bcrypt** hash for the supplied
username, and the password is verified with a constant-time bcrypt comparison.

- Caddy module ID: `http.authentication.providers.dbd`
- Caddyfile directive: `dbd_auth`
- Supported drivers: **PostgreSQL** (`postgres`), **MySQL/MariaDB** (`mysql`)
- Password format: **bcrypt** (e.g. `$2a$...`), as produced by `htpasswd -B`,
  Caddy's `caddy hash-password`, or most language bcrypt libraries.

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

Store bcrypt hashes, never plaintext. Generate one with Caddy:

```bash
caddy hash-password --plaintext 's3cret'
# $2a$14$....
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

- **bcrypt only.** Plaintext or fast-hash columns are intentionally not
  supported.
- **Timing.** Unknown usernames trigger a dummy bcrypt comparison so the
  response time for "no such user" is similar to "wrong password".
- **DB errors vs. auth failures.** A genuine database error (connectivity,
  syntax) returns a `500`, not a silent `401`, so outages are not mistaken for
  bad credentials.
- **Connection up front.** The pool is opened and pinged at config load, so a
  bad DSN fails fast rather than on the first request.

## Development

```bash
go test ./...        # unit tests (uses go-sqlmock, no real DB needed)
go vet ./...
```

## License

Apache-2.0. See [LICENSE](LICENSE).
