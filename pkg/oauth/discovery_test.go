package oauth

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vmkteam/mcpurl/pkg/gate"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCanonicalize(t *testing.T) {
	tests := []struct {
		in, want string
		wantErr  bool
	}{
		{"HTTPS://MCP.Acme.EXAMPLE/mcp", "https://mcp.acme.example/mcp", false},
		{"https://x.io/mcp/", "https://x.io/mcp", false},
		{"https://x.io/mcp#frag", "https://x.io/mcp", false},
		{"https://x.io", "https://x.io", false},
		{"ftp://x.io/mcp", "", true},
		{"not a url", "", true},
	}
	for _, tt := range tests {
		got, err := Canonicalize(tt.in)
		if tt.wantErr {
			assert.Error(t, err, tt.in) //nolint:testifylint // table mixes ok/err rows
		} else {
			assert.NoError(t, err, tt.in) //nolint:testifylint // table mixes ok/err rows
		}
		assert.Equal(t, tt.want, got, tt.in)
	}
}

func TestParseChallenge(t *testing.T) {
	c := parseChallenge(`Bearer resource_metadata="https://x/.well-known/oauth-protected-resource", scope="openid mcp", error="invalid_token", error_description="token is expired"`)
	assert.Equal(t, "https://x/.well-known/oauth-protected-resource", c.ResourceMetadata)
	assert.Equal(t, "openid mcp", c.Scope)
	assert.Equal(t, "invalid_token", c.Error)
	assert.Equal(t, "token is expired", c.ErrorDescription)
	assert.Equal(t, "invalid_token: token is expired", c.detail())
	assert.True(t, c.staleToken())

	assert.Empty(t, parseChallenge("").detail())
	assert.Equal(t, bearerChallenge{}, parseChallenge(""))

	// The authentik case: invalid_token with no description at all — a
	// rejection the client cannot fix by getting another token.
	c = parseChallenge(`Bearer resource_metadata="https://x/.well-known/oauth-protected-resource", error="invalid_token"`)
	assert.Equal(t, "invalid_token", c.detail())
	assert.False(t, c.staleToken())

	// error_description is free text: a gateway pasting the refused token into
	// it must not reach the error the MCP client renders (rejectionError).
	const jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.dBjftJeZ4CVP-mB92K27uh"
	c = parseChallenge(`Bearer error="invalid_token", error_description="Jwt expired: ` + jwt + `"`)
	assert.NotContains(t, c.detail(), jwt)
	assert.NotContains(t, rejectionError(c, checksIssued).Error(), jwt)
	assert.Contains(t, c.detail(), "Jwt expired: [redacted JWT]")
}

// full chain: PRM at path-insertion well-known → Keycloak-style OIDC
// path-append metadata, with issuer+resource validation en route.
func TestDiscoveryChain(t *testing.T) {
	mux := http.NewServeMux()
	var srvURL string
	// MCP endpoint lives at /mcp; PRM path-inserted.
	mux.HandleFunc("/.well-known/oauth-protected-resource/mcp", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]any{
			"resource":              srvURL + "/mcp",
			"authorization_servers": []string{srvURL + "/realms/acme"},
			"scopes_supported":      []string{"openid", "roles"},
		})
	})
	// Keycloak answers only on OIDC path-append.
	mux.HandleFunc("/realms/acme/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]any{
			"issuer":                           srvURL + "/realms/acme",
			"authorization_endpoint":           srvURL + "/realms/acme/auth",
			"token_endpoint":                   srvURL + "/realms/acme/token",
			"code_challenge_methods_supported": []string{"S256", "plain"},
		})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	srvURL = srv.URL

	f := &Flow{Endpoint: srv.URL + "/mcp", ClientID: "c", Logf: t.Logf}
	d, err := f.discover(context.Background(), "")
	require.NoError(t, err)
	assert.Equal(t, srvURL+"/realms/acme/token", d.AS.TokenEndpoint)
	assert.True(t, d.AS.FromOIDC)

	assert.Equal(t, []string{"openid", "roles"}, f.resolveScopes(d, ""),
		"PRM scopes must win absent a challenge")
	assert.Equal(t, []string{"mcp:tools"}, f.resolveScopes(d, `Bearer scope="mcp:tools"`),
		"challenge scope must be authoritative")
	// This AS publishes no scopes_supported at all, so nothing is appended.
}

// offline_access must reach the authorization request from every
// discovery-driven branch: neither PRM documents nor 401 challenges are
// obliged to list it, and without it the AS issues no refresh token — the
// bug that made every client restart pop a browser.
func TestResolveScopesAppendsOfflineAccess(t *testing.T) {
	offlineAS := &ASMetadata{ScopesSupported: []string{"openid", "profile", "offline_access"}, FromOIDC: true}

	tests := []struct {
		name      string
		as        *ASMetadata
		override  []string
		prm       []string
		challenge string
		want      []string
	}{
		{name: "PRM scopes", as: offlineAS, prm: []string{"openid", "profile", "email"},
			want: []string{"openid", "profile", "email", "offline_access"}},
		{name: "challenge scope", as: offlineAS, challenge: `Bearer scope="mcp:tools"`,
			want: []string{"mcp:tools", "offline_access"}},
		{name: "OIDC default", as: offlineAS,
			want: []string{"openid", "profile", "offline_access"}},
		{name: "already present", as: offlineAS, prm: []string{"openid", "offline_access"},
			want: []string{"openid", "offline_access"}},
		// Appending a scope the AS never mentions risks invalid_scope.
		{name: "not advertised", as: &ASMetadata{ScopesSupported: []string{"openid"}},
			prm:  []string{"openid", "email"},
			want: []string{"openid", "email"}},
		{name: "explicit override wins verbatim", as: offlineAS, override: []string{"openid"},
			prm: []string{"email"}, want: []string{"openid"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &Flow{Scopes: tt.override, Logf: t.Logf}
			d := &discovery{AS: tt.as, ResourceScopes: slices.Clone(tt.prm)}
			got := f.resolveScopes(d, tt.challenge)
			assert.Equal(t, tt.want, got)
			// The result outlives discovery inside a stored Token, so it must
			// own its memory rather than alias the cache.
			if len(tt.override) == 0 && len(got) > 0 {
				got[0] = "clobbered"
			}
			assert.Equal(t, tt.prm, d.ResourceScopes, "cached discovery state must not be aliased or mutated")
		})
	}
}

func TestDiscoveryIssuerMismatchRejected(t *testing.T) {
	mux := http.NewServeMux()
	var srvURL string
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]any{
			"issuer":                           "https://evil.example.com",
			"authorization_endpoint":           srvURL + "/auth",
			"token_endpoint":                   srvURL + "/token",
			"code_challenge_methods_supported": []string{"S256"},
		})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	srvURL = srv.URL

	f := &Flow{Endpoint: "https://mcp.example.com/mcp", ClientID: "c", Issuer: srv.URL, Logf: t.Logf}
	_, err := f.discover(context.Background(), "")
	require.Error(t, err, "issuer mismatch must be rejected")
}

func TestDiscoveryNoPKCERefused(t *testing.T) {
	mux := http.NewServeMux()
	var srvURL string
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]any{
			"issuer":                 srvURL,
			"authorization_endpoint": srvURL + "/auth",
			"token_endpoint":         srvURL + "/token",
			// no code_challenge_methods_supported
		})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	srvURL = srv.URL

	f := &Flow{Endpoint: "https://mcp.example.com/mcp", ClientID: "c", Issuer: srv.URL, Logf: t.Logf}
	_, err := f.discover(context.Background(), "")
	require.ErrorContains(t, err, "PKCE", "PKCE-less AS must be refused")
}

func TestDiscoveryPRMResourceMismatchSkipped(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/oauth-protected-resource/mcp", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]any{
			"resource":              "https://other.example.com/mcp",
			"authorization_servers": []string{"https://as.example.com"},
		})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	f := &Flow{Endpoint: srv.URL + "/mcp", ClientID: "c", Logf: t.Logf}
	_, err := f.discover(context.Background(), "")
	require.Error(t, err, "PRM resource mismatch must not be trusted")
}

func TestRequireHTTPS(t *testing.T) {
	assert.NoError(t, requireHTTPS("http://127.0.0.1:8080/x"), "loopback http must pass")  //nolint:testifylint // value check
	assert.NoError(t, requireHTTPS("http://localhost:8080/x"), "localhost http must pass") //nolint:testifylint // value check
	assert.Error(t, requireHTTPS("http://internal.corp/x"), "non-loopback http must fail")
}

// headerOnlyRS is the resource server of docs/tasks/04: an MCP endpoint at
// /plugins/p/mcp on a host whose web app owns /.well-known/ and answers every
// unknown path with its index.html and a 200. The 401's resource_metadata is
// the only way to its metadata.
type headerOnlyRS struct {
	srv      *httptest.Server
	status   int    // the probe's answer; 401 comes with the challenge
	metaURL  string // resource_metadata; default: its own non-well-known path
	scope    string // challenge scope, when set
	redirect string // its PRM path answers 302 to this URL when set
	probes   atomic.Int32
	requests atomic.Int32
}

func newHeaderOnlyRS(t *testing.T, issuer string) *headerOnlyRS {
	rs := &headerOnlyRS{status: http.StatusUnauthorized}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /plugins/p/mcp", func(w http.ResponseWriter, _ *http.Request) {
		rs.probes.Add(1)
		if rs.status == http.StatusUnauthorized {
			meta := rs.metaURL
			if meta == "" {
				meta = rs.srv.URL + "/plugins/p/.well-known/oauth-protected-resource"
			}
			challenge := `Bearer resource_metadata="` + meta + `"`
			if rs.scope != "" {
				challenge += `, scope="` + rs.scope + `"`
			}
			w.Header().Set("WWW-Authenticate", challenge)
		}
		w.WriteHeader(rs.status)
	})
	mux.HandleFunc("GET /plugins/p/.well-known/oauth-protected-resource", func(w http.ResponseWriter, r *http.Request) {
		if rs.redirect != "" {
			http.Redirect(w, r, rs.redirect, http.StatusFound)
			return
		}
		writeJSON(w, rs.prm(issuer))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte("<!doctype html><html><body>app</body></html>"))
	})
	rs.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rs.requests.Add(1)
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(rs.srv.Close)
	return rs
}

func (rs *headerOnlyRS) endpoint() string { return rs.srv.URL + "/plugins/p/mcp" }

func (rs *headerOnlyRS) prm(issuer string) map[string]any {
	return map[string]any{
		"resource":              rs.endpoint(),
		"authorization_servers": []string{issuer},
		"scopes_supported":      []string{"openid", "entitlements"},
	}
}

// newHeaderOnlyFlow is the browser flow with a client_id and no issuer: RFC
// 9728 is the only way to the authorization server. The counter is its logins.
func newHeaderOnlyFlow(t *testing.T, as *fakeAS, rs *headerOnlyRS, dir string) (*Flow, *atomic.Int32) {
	var logins atomic.Int32
	f := newTestFlow(t, as, dir)
	f.Endpoint, f.Issuer = rs.endpoint(), ""
	f.loginFn = func(_ context.Context, d *discovery, scopes []string) (*Token, error) {
		logins.Add(1)
		assert.Equal(t, as.srv.URL, d.AS.Issuer)
		return &Token{AccessToken: "login-access", RefreshToken: "login-refresh",
			Expiry: time.Now().Add(time.Hour), Scopes: scopes}, nil
	}
	return f, &logins
}

// The bridge's first request asks the server before discovering, as login
// does: a resource server that publishes its metadata only through the 401
// is found on bridge start, not just by `mcpurl login`.
func TestDiscoveryFollowsProbedChallenge(t *testing.T) {
	as := newFakeAS(t)

	t.Run("empty store: login", func(t *testing.T) {
		rs := newHeaderOnlyRS(t, as.srv.URL)
		f, logins := newHeaderOnlyFlow(t, as, rs, t.TempDir())
		tok, err := f.Token(context.Background(), "", "")
		require.NoError(t, err)
		assert.Equal(t, "login-access", tok)
		assert.EqualValues(t, 1, logins.Load())
		assert.EqualValues(t, 1, rs.probes.Load())
	})

	// The cold start after the access token expired: refresh needs the token
	// endpoint, so discovery runs — without a 401 in hand.
	t.Run("expired token: refresh, no browser", func(t *testing.T) {
		fresh := newFakeAS(t) // seedToken plants refresh-0: no rotation yet
		rs := newHeaderOnlyRS(t, fresh.srv.URL)
		f, logins := newHeaderOnlyFlow(t, fresh, rs, t.TempDir())
		seedToken(t, f)
		tok, err := f.Token(context.Background(), "", "")
		require.NoError(t, err)
		assert.Equal(t, "access-1", tok)
		assert.Zero(t, logins.Load())
		assert.EqualValues(t, 1, fresh.refreshCalls.Load())
	})

	// The challenge's scope is authoritative (spec), the probe's included —
	// for the bridge and for `mcpurl login` alike.
	t.Run("probe scope", func(t *testing.T) {
		rs := newHeaderOnlyRS(t, as.srv.URL)
		rs.scope = "mcp:read"
		f, _ := newHeaderOnlyFlow(t, as, rs, t.TempDir())
		_, err := f.Token(context.Background(), "", "")
		require.NoError(t, err)
		stored, err := f.Store.Load(flowKey(f))
		require.NoError(t, err)
		assert.Equal(t, []string{"mcp:read", "offline_access"}, stored.Scopes)

		f, _ = newHeaderOnlyFlow(t, as, rs, t.TempDir())
		tok, err := f.Login(context.Background())
		require.NoError(t, err)
		assert.Equal(t, []string{"mcp:read", "offline_access"}, tok.Scopes)
		assert.EqualValues(t, 2, rs.probes.Load(), "login probes inside discovery, once")
	})
}

// A configured issuer skips RFC 9728 for the browser flow: nothing reaches
// the resource server, neither from the bridge nor from login.
func TestDiscoveryWithIssuerSendsNoProbe(t *testing.T) {
	as := newFakeAS(t)
	rs := newHeaderOnlyRS(t, as.srv.URL)
	f, _ := newHeaderOnlyFlow(t, as, rs, t.TempDir())
	f.Issuer = as.srv.URL
	seedToken(t, f)

	tok, err := f.Token(context.Background(), "", "")
	require.NoError(t, err)
	assert.Equal(t, "access-1", tok)
	_, err = f.Login(context.Background())
	require.NoError(t, err)
	assert.Zero(t, rs.requests.Load())
}

// The client_credentials grant pins the issuer but still reads the PRM for
// its scopes, so it asks for the challenge too.
func TestClientCredentialsFollowsProbedChallenge(t *testing.T) {
	secret := "app-pass"
	as := newCCAS(t, "svc", secret)
	rs := newHeaderOnlyRS(t, as.srv.URL)
	f := newCCFlow(t, as, t.TempDir(), "svc", &secret)
	f.Endpoint = rs.endpoint()

	_, err := f.Token(context.Background(), "", "")
	require.NoError(t, err)
	assert.EqualValues(t, 1, rs.probes.Load())
	as.mu.Lock()
	defer as.mu.Unlock()
	assert.Equal(t, "openid entitlements offline_access", as.ccForm.Get("scope"))
}

// With no challenge to follow, the well-known fallback runs in spec order,
// and the error says what every candidate answered — the probe included.
func TestDiscoveryErrorListsEveryCandidate(t *testing.T) {
	for _, tt := range []struct {
		name   string
		status int
	}{
		{"proxy refuses", http.StatusForbidden},
		{"server does not challenge", http.StatusOK},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rs := newHeaderOnlyRS(t, "https://as.example.com")
			rs.status = tt.status
			f := &Flow{Endpoint: rs.endpoint(), ClientID: "c", Logf: t.Logf}

			_, err := f.discover(context.Background(), "")
			require.Error(t, err)
			assert.Equal(t, "protected resource metadata not found for "+rs.endpoint()+":\n"+
				fmt.Sprintf("  probe POST → %d, no WWW-Authenticate\n", tt.status)+
				"  GET "+rs.srv.URL+"/.well-known/oauth-protected-resource/plugins/p/mcp: 200 text/html, not a metadata document\n"+
				"  GET "+rs.srv.URL+"/.well-known/oauth-protected-resource: 200 text/html, not a metadata document",
				err.Error())
		})
	}

	// A 401 from the bridge that names no resource_metadata says so too.
	rs := newHeaderOnlyRS(t, "https://as.example.com")
	f := &Flow{Endpoint: rs.endpoint(), ClientID: "c", Logf: t.Logf}
	_, err := f.discover(context.Background(), `Bearer error="invalid_token"`)
	require.ErrorContains(t, err, "\n  401, WWW-Authenticate without resource_metadata\n")
	assert.Zero(t, rs.probes.Load(), "a 401 in hand needs no probe")
}

// Metadata is a 200 with application/json (RFC 9728 §3.2, RFC 8414 §3.2):
// anything else is skipped before the decoder sees it.
func TestFetchJSONRequiresJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ct := r.URL.Query().Get("ct"); ct != "" {
			w.Header().Set("Content-Type", ct)
		}
		w.Write([]byte(r.URL.Query().Get("body")))
	}))
	defer srv.Close()
	get := func(ct, body string) error {
		var out map[string]any
		return (&Flow{}).fetchJSON(context.Background(), srv.URL+"/?"+url.Values{"ct": {ct}, "body": {body}}.Encode(), &out)
	}

	for _, ct := range []string{"application/json", "application/json; charset=utf-8", "Application/JSON", "application/problem+json"} {
		require.NoError(t, get(ct, `{"issuer":"x"}`), ct)
	}
	err := get("text/html; charset=utf-8", "<!doctype html>")
	require.ErrorContains(t, err, "/?body=")
	assert.Contains(t, err.Error(), ": 200 text/html, not a metadata document")
	assert.NotContains(t, err.Error(), "invalid character", "the decoder must not see the page")
	require.ErrorContains(t, get("text/plain", `{"issuer":"x"}`), "200 text/plain, not a metadata document")
	require.ErrorContains(t, get("application/json", "<html>"), "bad JSON")
}

// One process probes once: discovery is cached, the errClientGone round of
// Token included.
func TestDiscoveryProbesOncePerProcess(t *testing.T) {
	as := newFakeAS(t)
	as.dcr = true
	rs := newHeaderOnlyRS(t, as.srv.URL)
	dir := t.TempDir()
	var logins atomic.Int32
	process := func() *Flow {
		f := newDCRFlow(t, as, dir, &logins)
		f.Endpoint, f.Issuer = rs.endpoint(), ""
		return f
	}

	_, err := process().Token(context.Background(), "", "")
	require.NoError(t, err)
	assert.EqualValues(t, 1, rs.probes.Load())

	// The next process finds its token expired and the client forgotten:
	// refresh → invalid_client → errClientGone → register → login.
	canonical, _ := Canonicalize(rs.endpoint())
	require.NoError(t, (&FileStore{Dir: dir + "/tokens"}).Save(Key(canonical, "dyn-1"), &Token{
		AccessToken: "access-0", RefreshToken: "refresh-0", Expiry: time.Now().Add(-time.Minute)}))
	as.forgetClients()
	f := process()
	tok, err := f.Token(context.Background(), "", "")
	require.NoError(t, err)
	assert.Equal(t, "login-access-2", tok)
	assert.EqualValues(t, 2, as.registrations.Load(), "the errClientGone round ran")
	assert.EqualValues(t, 2, rs.probes.Load(), "one probe per process, the second round answered from the cache")
}

// gateRecorder notes every request a flow sends and the gate header on it.
type gateRecorder struct {
	mu   sync.Mutex
	seen []string // "METHOD URL gate=<value>"
}

func (g *gateRecorder) RoundTrip(r *http.Request) (*http.Response, error) {
	g.mu.Lock()
	g.seen = append(g.seen, fmt.Sprintf("%s %s gate=%s", r.Method, r.URL, r.Header.Get("X-Gate")))
	g.mu.Unlock()
	return http.DefaultTransport.RoundTrip(r)
}

func (g *gateRecorder) requests() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.seen)
}

// Discovery goes through the client the profile headers ride on (pkg/gate):
// the probe and the PRM GETs pass a gate in front of the MCP server, while
// the authorization server, metadata on another origin and a redirect away
// get nothing.
func TestDiscoveryProfileHeaders(t *testing.T) {
	// run discovers through a recorder with the gate header set, after setup
	// shaped the resource server; it returns every request the flow sent.
	run := func(t *testing.T, setup func(rs *headerOnlyRS, issuer string)) (*fakeAS, *headerOnlyRS, []string) {
		as := newFakeAS(t)
		rs := newHeaderOnlyRS(t, as.srv.URL)
		setup(rs, as.srv.URL)
		f, _ := newHeaderOnlyFlow(t, as, rs, t.TempDir())
		rec := &gateRecorder{}
		var err error
		f.HTTP, err = gate.Client(&http.Client{Transport: rec}, rs.endpoint(), http.Header{"X-Gate": {"secret"}})
		require.NoError(t, err)
		_, err = f.Token(context.Background(), "", "")
		require.NoError(t, err)
		return as, rs, rec.requests()
	}
	// elsewhere serves rs's metadata from another origin.
	elsewhere := func(t *testing.T, rs *headerOnlyRS, issuer string) *httptest.Server {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, rs.prm(issuer)) }))
		t.Cleanup(srv.Close)
		return srv
	}

	t.Run("own origin only", func(t *testing.T) {
		as, rs, seen := run(t, func(*headerOnlyRS, string) {})
		assert.Contains(t, seen, "POST "+rs.endpoint()+" gate=secret")
		assert.Contains(t, seen, "GET "+rs.srv.URL+"/plugins/p/.well-known/oauth-protected-resource gate=secret")
		for _, r := range seen {
			if strings.Contains(r, as.srv.URL) {
				assert.True(t, strings.HasSuffix(r, " gate="), "the AS got the gate header: %s", r)
			}
		}
	})

	t.Run("metadata on another origin", func(t *testing.T) {
		var other *httptest.Server
		_, _, seen := run(t, func(rs *headerOnlyRS, issuer string) {
			other = elsewhere(t, rs, issuer)
			rs.metaURL = other.URL + "/prm"
		})
		assert.Contains(t, seen, "GET "+other.URL+"/prm gate=")
	})

	t.Run("redirect away", func(t *testing.T) {
		var other *httptest.Server
		_, rs, seen := run(t, func(rs *headerOnlyRS, issuer string) {
			other = elsewhere(t, rs, issuer)
			rs.redirect = other.URL + "/prm"
		})
		assert.Contains(t, seen, "GET "+rs.srv.URL+"/plugins/p/.well-known/oauth-protected-resource gate=secret")
		assert.Contains(t, seen, "GET "+other.URL+"/prm gate=")
	})

	// The gate stands in front of the whole host: an authorization server
	// behind it is out of reach without the header, token requests included.
	t.Run("authorization server on the same origin", func(t *testing.T) {
		as := newFakeAS(t)
		as.prmAS = as.srv.URL
		f := newTestFlow(t, as, t.TempDir())
		f.Endpoint, f.Issuer = as.srv.URL+"/mcp", ""
		seedToken(t, f)
		rec := &gateRecorder{}
		var err error
		f.HTTP, err = gate.Client(&http.Client{Transport: rec}, f.Endpoint, http.Header{"X-Gate": {"secret"}})
		require.NoError(t, err)
		_, err = f.Token(context.Background(), "", "")
		require.NoError(t, err)

		seen := rec.requests()
		assert.Contains(t, seen, "GET "+as.srv.URL+"/.well-known/openid-configuration gate=secret")
		assert.Contains(t, seen, "POST "+as.srv.URL+"/token gate=secret")
	})
}

// transportFunc answers requests without a network: the only way to have a
// plain http URL on a host that is not loopback.
type transportFunc func(*http.Request) *http.Response

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r), nil }

// Metadata read over plain http could name any token endpoint, so a redirect
// there is no answer, and discovery goes on to the next candidate. Following
// one to another https origin is covered by TestDiscoveryProfileHeaders.
func TestMetadataRedirectToPlainHTTP(t *testing.T) {
	const issuer = "https://idp.example.com"
	for _, target := range []string{"http://idp.example.com/md", "http://127.0.0.1:1/md"} {
		t.Run(target, func(t *testing.T) {
			var seen []string
			respond := func(status int, header, value, body string) *http.Response {
				return &http.Response{StatusCode: status, Header: http.Header{header: {value}}, Body: io.NopCloser(strings.NewReader(body))}
			}
			f := newTestFlow(t, newFakeAS(t), t.TempDir())
			f.HTTP = &http.Client{Transport: transportFunc(func(r *http.Request) *http.Response {
				seen = append(seen, r.URL.String())
				if r.URL.Path == "/.well-known/oauth-authorization-server" {
					return respond(http.StatusFound, "Location", target, "")
				}
				return respond(http.StatusOK, "Content-Type", "application/json", `{"issuer":"`+issuer+`",
					"authorization_endpoint":"`+issuer+`/auth","token_endpoint":"`+issuer+`/token","code_challenge_methods_supported":["S256"]}`)
			})}

			var md ASMetadata
			err := f.fetchJSON(context.Background(), issuer+"/.well-known/oauth-authorization-server", &md)
			require.ErrorContains(t, err, "redirect to "+target+" not followed: it is not https")

			as, err := f.discoverAS(context.Background(), issuer)
			require.NoError(t, err)
			assert.Equal(t, issuer+"/token", as.TokenEndpoint)
			assert.NotContains(t, seen, target)
		})
	}
}
