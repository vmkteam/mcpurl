// Package gate sends a profile's extra headers (`headers`, `--header`) to the
// MCP server's origin and nowhere else.
//
// The headers may hold a secret for a gate in front of the server — a pre-auth
// header at its reverse proxy, a 403 for every request without it — so the
// MCP traffic and the discovery requests to that server both need them, and
// no other host may see them: not an authorization server elsewhere, not a
// resource_metadata URL on another host, not the target of a redirect away.
// http.Client alone forwards a request's headers along every redirect and
// strips only Authorization and Cookie when the host changes.
//
// It lives here because pkg/mcp (the bridge's requests) and pkg/oauth (the
// challenge probe, the metadata GETs) share one *http.Client and deliberately
// do not import each other. One rule, one place to audit.
package gate

import (
	"net/http"
	"net/url"
	"strings"
)

// Client returns a copy of c whose requests to endpoint's origin (scheme,
// host, port) carry h, wherever the request does not set the header itself.
// The check runs per request, every redirect hop on its own. With no headers
// c is returned as is.
func Client(c *http.Client, endpoint string, h http.Header) (*http.Client, error) {
	if len(h) == 0 {
		return c, nil
	}
	origin, err := url.Parse(endpoint)
	if err != nil {
		return nil, err
	}
	out := *c
	base := out.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	out.Transport = &transport{base: base, origin: origin, headers: h.Clone()}
	return &out, nil
}

type transport struct {
	base    http.RoundTripper
	origin  *url.URL
	headers http.Header
}

func (t *transport) RoundTrip(r *http.Request) (*http.Response, error) {
	if !sameOrigin(r.URL, t.origin) {
		return t.base.RoundTrip(r)
	}
	r = r.Clone(r.Context()) // a RoundTripper must not modify the caller's request
	for k, vs := range t.headers {
		if len(r.Header.Values(k)) > 0 {
			continue // the request's own header wins (Authorization, Accept)
		}
		for _, v := range vs {
			r.Header.Add(k, v)
		}
	}
	return t.base.RoundTrip(r)
}

// sameOrigin compares scheme, host and port (RFC 6454), a default port
// spelled out or not.
func sameOrigin(a, b *url.URL) bool {
	return strings.EqualFold(a.Scheme, b.Scheme) &&
		strings.EqualFold(a.Hostname(), b.Hostname()) &&
		port(a) == port(b)
}

func port(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}
