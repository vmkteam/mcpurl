// Package gate keeps what a request carries on the origin it was meant for: a
// profile's extra headers (`headers`, `--header`) go to the MCP server's
// origin and nowhere else, and a redirect is followed within one origin only.
//
// The headers may hold a secret for a gate in front of the server — a pre-auth
// header at its reverse proxy, a 403 for every request without it — so the
// MCP traffic and the discovery requests to that server both need them, and
// no other host may see them: not an authorization server elsewhere, not a
// resource_metadata URL on another host, not the target of a redirect away.
//
// Redirects need their own rule. http.Client alone follows them anywhere: the
// session id and, on 307/308, the body — tool arguments — go along to any
// host, and the bearer token to any port or subdomain of the same one, plain
// http included. That last case needs no attacker: a server behind a TLS proxy
// it does not know about redirects /mcp to http://…/mcp/.
//
// It lives here because pkg/mcp (the bridge's requests) and pkg/oauth (the
// challenge probe, the metadata GETs) share one *http.Client and deliberately
// do not import each other. One rule, one place to audit.
package gate

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// maxRedirects is the limit net/http applies by default.
const maxRedirects = 10

// Client returns a copy of c whose requests to endpoint's origin (scheme,
// host, port) carry h, wherever the request does not set the header itself.
// The check runs per request, every redirect hop on its own. The copy follows
// redirects by checkRedirect; a request with other needs (metadata, the token
// endpoint) sets its own CheckRedirect on a copy, and the headers still hold
// to the origin.
func Client(c *http.Client, endpoint string, h http.Header) (*http.Client, error) {
	out := *c
	out.CheckRedirect = checkRedirect
	if len(h) == 0 {
		return &out, nil
	}
	origin, err := url.Parse(endpoint)
	if err != nil {
		return nil, err
	}
	base := out.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	out.Transport = &transport{base: base, origin: origin, headers: h.Clone()}
	return &out, nil
}

// checkRedirect follows a redirect that stays on the origin of the request
// and keeps its method — /mcp to /mcp/ by 307, which servers do. Anything else
// fails the request with an error that names the URL to configure: on
// 301/302/303 net/http would replay a POST as a GET without a body, and the
// message would be lost behind a 200.
func checkRedirect(req *http.Request, via []*http.Request) error {
	from := via[0]
	target := *req.URL
	target.User, target.RawQuery, target.Fragment = nil, "", "" // may hold a secret, and is not needed to act
	refused := fmt.Sprintf("redirect to %s not followed", &target)
	if req.Response != nil {
		refused = fmt.Sprintf("HTTP %d %s", req.Response.StatusCode, refused)
	}

	switch {
	case len(via) >= maxRedirects:
		return fmt.Errorf("stopped after %d redirects", maxRedirects)
	case sameOrigin(from.URL, req.URL) && req.Method == from.Method:
		return nil
	case sameOrigin(from.URL, req.URL):
		return fmt.Errorf("%s: it would turn the %s into a %s; configure that URL instead", refused, from.Method, req.Method)
	case from.URL.Scheme == "https" && target.Scheme == "http" && strings.EqualFold(from.URL.Hostname(), target.Hostname()):
		// Never suggest the plain http URL: the server just does not know that
		// it is behind TLS.
		target.Scheme, target.Host = from.URL.Scheme, from.URL.Host
		return fmt.Errorf("%s: it is plain http; configure %s instead", refused, &target)
	default:
		return errors.New(refused + ": it is another origin; if the server has moved there, configure that URL instead")
	}
}

// Cause strips the *url.Error http.Client wraps its errors in, for a caller
// that names the method and the URL itself. On a refused redirect the wrapper
// names the raw Location instead of the URL requested — as if the request had
// gone there, and with the query checkRedirect leaves out.
func Cause(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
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
