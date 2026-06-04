package caddyauthdbd

import (
	"strconv"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/caddyauth"
)

func init() {
	httpcaddyfile.RegisterHandlerDirective("dbd_auth", parseCaddyfileHandler)
	httpcaddyfile.RegisterDirectiveOrder("dbd_auth", httpcaddyfile.Before, "basic_auth")
}

// parseCaddyfileHandler parses the `dbd_auth` directive and produces an
// authentication handler configured with the DBD provider.
//
//	dbd_auth [<matcher>] {
//	    driver                 postgres|mysql
//	    dsn                    <connection string>
//	    query                  <SQL with one placeholder returning the bcrypt hash>
//	    realm                  <realm>
//	    max_open_connections   <int>
//	    max_idle_connections   <int>
//	    conn_max_lifetime      <duration>
//	    query_timeout          <duration>
//	}
func parseCaddyfileHandler(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	var d DBD
	if err := d.UnmarshalCaddyfile(h.Dispenser); err != nil {
		return nil, err
	}
	return caddyauth.Authentication{
		ProvidersRaw: caddy.ModuleMap{
			"dbd": caddyconfig.JSON(d, nil),
		},
	}, nil
}

// UnmarshalCaddyfile populates the DBD config from Caddyfile tokens.
func (d *DBD) UnmarshalCaddyfile(disp *caddyfile.Dispenser) error {
	disp.Next() // consume directive name

	for disp.NextBlock(0) {
		switch disp.Val() {
		case "driver":
			if !disp.AllArgs(&d.Driver) {
				return disp.ArgErr()
			}
		case "dsn":
			if !disp.AllArgs(&d.DSN) {
				return disp.ArgErr()
			}
		case "query":
			if !disp.AllArgs(&d.Query) {
				return disp.ArgErr()
			}
		case "realm":
			if !disp.AllArgs(&d.Realm) {
				return disp.ArgErr()
			}
		case "max_open_connections":
			n, err := intArg(disp)
			if err != nil {
				return err
			}
			d.MaxOpenConnections = n
		case "max_idle_connections":
			n, err := intArg(disp)
			if err != nil {
				return err
			}
			d.MaxIdleConnections = n
		case "conn_max_lifetime":
			dur, err := durationArg(disp)
			if err != nil {
				return err
			}
			d.ConnMaxLifetime = caddy.Duration(dur)
		case "query_timeout":
			dur, err := durationArg(disp)
			if err != nil {
				return err
			}
			d.QueryTimeout = caddy.Duration(dur)
		default:
			return disp.Errf("unrecognized dbd_auth option %q", disp.Val())
		}
	}
	return nil
}

// intArg reads exactly one integer argument for the current option token.
func intArg(disp *caddyfile.Dispenser) (int, error) {
	opt := disp.Val()
	var v string
	if !disp.AllArgs(&v) {
		return 0, disp.ArgErr()
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, disp.Errf("%s: invalid integer %q: %v", opt, v, err)
	}
	return n, nil
}

// durationArg reads exactly one duration argument for the current option token.
func durationArg(disp *caddyfile.Dispenser) (time.Duration, error) {
	opt := disp.Val()
	var v string
	if !disp.AllArgs(&v) {
		return 0, disp.ArgErr()
	}
	dur, err := caddy.ParseDuration(v)
	if err != nil {
		return 0, disp.Errf("%s: invalid duration %q: %v", opt, v, err)
	}
	return dur, nil
}

var _ caddyfile.Unmarshaler = (*DBD)(nil)
