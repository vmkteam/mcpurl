package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeAS is an authorization server with rotating refresh tokens: the grant
// is valid only for the CURRENT refresh token, like Keycloak with "Revoke
// Refresh Token" enabled.
type fakeAS struct {
	srv *httptest.Server

	mu             sync.Mutex
	seq            int
	currentRefresh string
	invalidGrants  atomic.Int32
	refreshCalls   atomic.Int32
	alwaysInvalid  bool
	expiresIn      int64
	grantedScope   string // echoed as the response `scope` when set
	tokenPage      int    // when set, the token endpoint answers this status with an HTML page

	// Dynamic client registration (register_test.go): with dcr the AS
	// advertises registration_endpoint, and its token endpoint answers
	// invalid_client to any client_id it has not registered (or forgot).
	dcr             bool
	registrationURL string // advertised instead of its own /register when set
	registerStatus  int    // with registerBody: the registration answer, verbatim
	registerBody    string
	registrations   atomic.Int32
	redirectURIs    []string        // of the last registration (guarded by mu)
	clients         map[string]bool // registered client_ids (guarded by mu)

	// client_credentials grant (credentials_test.go): the token endpoint
	// mints for ccUser + ccSecret in the form, or — with ccUser empty — for
	// ccSecret as the HTTP Basic client secret.
	ccUser, ccSecret string
	ccErr, ccErrDesc string // forced refusal when ccErr is set
	ccNoExpiry       bool   // answer without expires_in
	ccRedirect       string // answer 307 to this URL instead
	m2mOnly          bool   // metadata without authorization_endpoint and PKCE
	prmAS            string // when set, /mcp publishes PRM naming this AS
	mints            atomic.Int32
	ccForm           url.Values // of the last mint request (guarded by mu)
	ccBasicID        string     // decoded HTTP Basic user of the last mint (guarded by mu)
	ccBasicSecret    string     // decoded HTTP Basic password of the last mint (guarded by mu)
}

// writeJSON answers like a metadata endpoint must (RFC 8414 §3.2, RFC 9728
// §3.2): with application/json. Without the header net/http sniffs the body
// as text/plain, and discovery rightly refuses it.
func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func newFakeAS(t *testing.T) *fakeAS {
	f := &fakeAS{currentRefresh: "refresh-0", expiresIn: 1, clients: map[string]bool{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		md := map[string]any{
			"issuer":                           f.srv.URL,
			"authorization_endpoint":           f.srv.URL + "/auth",
			"token_endpoint":                   f.srv.URL + "/token",
			"scopes_supported":                 []string{"openid", "profile", "offline_access"},
			"code_challenge_methods_supported": []string{"S256"},
		}
		switch {
		case f.registrationURL != "":
			md["registration_endpoint"] = f.registrationURL
		case f.dcr:
			md["registration_endpoint"] = f.srv.URL + "/register"
		}
		if f.m2mOnly {
			delete(md, "authorization_endpoint")
			delete(md, "code_challenge_methods_supported")
		}
		writeJSON(w, md)
	})
	mux.HandleFunc("/register", f.register)
	mux.HandleFunc("/.well-known/oauth-protected-resource/mcp", func(w http.ResponseWriter, r *http.Request) {
		if f.prmAS == "" {
			http.NotFound(w, r)
			return
		}
		writeJSON(w, map[string]any{
			"resource":              f.srv.URL + "/mcp",
			"authorization_servers": []string{f.prmAS},
			"scopes_supported":      []string{"openid", "entitlements"},
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if f.tokenPage != 0 { // a proxy or an error page in front of the AS
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(f.tokenPage)
			w.Write([]byte("<!doctype html><html><body>Bad Gateway</body></html>"))
			return
		}
		r.ParseForm()
		if r.Form.Get("grant_type") == GrantClientCredentials {
			f.clientCredentials(w, r)
			return
		}
		if r.Form.Get("grant_type") != "refresh_token" {
			http.Error(w, `{"error":"unsupported_grant_type"}`, http.StatusBadRequest)
			return
		}
		f.refreshCalls.Add(1)
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.dcr && !f.clients[r.Form.Get("client_id")] {
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"error":"invalid_client"}`))
			return
		}
		if f.alwaysInvalid || r.Form.Get("refresh_token") != f.currentRefresh {
			f.invalidGrants.Add(1)
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		f.seq++
		f.currentRefresh = fmt.Sprintf("refresh-%d", f.seq)
		resp := map[string]any{
			"access_token":  fmt.Sprintf("access-%d", f.seq),
			"refresh_token": f.currentRefresh,
			"expires_in":    f.expiresIn,
		}
		if f.grantedScope != "" {
			resp["scope"] = f.grantedScope
		}
		json.NewEncoder(w).Encode(resp)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

// writeFn adapts a func to io.Writer for capturing Flow.Msg output.
type writeFn func([]byte) (int, error)

func (w writeFn) Write(p []byte) (int, error) { return w(p) }

func newTestFlow(t *testing.T, as *fakeAS, dir string) *Flow {
	return &Flow{
		Endpoint: "https://mcp.example.com/mcp",
		ClientID: "test-client",
		Issuer:   as.srv.URL,
		Store:    &FileStore{Dir: dir + "/tokens"},
		Clients:  &ClientStore{Dir: dir + "/clients"},
		LockDir:  dir + "/locks",
		Logf:     t.Logf,
		Msg:      writeFn(func(p []byte) (int, error) { t.Logf("%s", p); return len(p), nil }),
	}
}

// flowKey is the store key f uses for its token — identity included, so it
// stays right for a client_credentials flow too.
func flowKey(f *Flow) string {
	canonical, _ := Canonicalize(f.Endpoint)
	return Key(canonical, f.identity())
}

// captureOutput routes everything the flows say — debug, warnings, user
// messages — into one list; the returned func snapshots it.
func captureOutput(flows ...*Flow) func() []string {
	var (
		mu    sync.Mutex
		lines []string
	)
	capture := func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, fmt.Sprintf(format, args...))
	}
	for _, f := range flows {
		f.Logf, f.Warnf = capture, capture
		f.Msg = writeFn(func(p []byte) (int, error) { capture("%s", p); return len(p), nil })
	}
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(lines)
	}
}

func seedToken(t *testing.T, f *Flow) string {
	t.Helper()
	key := flowKey(f)
	err := f.Store.Save(key, &Token{
		AccessToken:  "access-0",
		RefreshToken: "refresh-0",
		Expiry:       time.Now().Add(-time.Minute), // already expired
	})
	require.NoError(t, err)
	return key
}

// THE regression test (05-plan.md M3): two independent Flow instances (≈ two
// processes sharing only the token dir + lock dir) hammer refresh against an
// AS with rotating refresh tokens. mcp-remote historically lost tokens here.
func TestRefreshRotationRace(t *testing.T) {
	as := newFakeAS(t)
	dir := t.TempDir()
	f1 := newTestFlow(t, as, dir)
	f2 := newTestFlow(t, as, dir)
	key := seedToken(t, f1)

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, f := range []*Flow{f1, f2} {
		wg.Add(1)
		go func(f *Flow) {
			defer wg.Done()
			for range 25 {
				if _, err := f.Token(context.Background(), "", ""); err != nil {
					errs <- fmt.Errorf("Token: %w", err)
					return
				}
			}
		}(f)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}

	assert.EqualValues(t, 0, as.invalidGrants.Load(),
		"invalid_grant responses — rotation race lost tokens")
	final, err := f1.Store.Load(key)
	require.NoError(t, err)
	as.mu.Lock()
	current := as.currentRefresh
	as.mu.Unlock()
	assert.Equal(t, current, final.RefreshToken, "stored refresh vs server current")
	t.Logf("refresh calls: %d, rotations survived", as.refreshCalls.Load())
}

// "Both tokens expired" (mcp-remote issue #256): must end in exactly ONE
// interactive login, never a loop.
func TestBothExpiredSingleLogin(t *testing.T) {
	as := newFakeAS(t)
	as.alwaysInvalid = true
	dir := t.TempDir()
	f := newTestFlow(t, as, dir)
	seedToken(t, f)

	var logins atomic.Int32
	f.loginFn = func(_ context.Context, _ *discovery, _ []string) (*Token, error) {
		logins.Add(1)
		return &Token{AccessToken: "login-access", RefreshToken: "login-refresh",
			Expiry: time.Now().Add(time.Hour)}, nil
	}

	tok, err := f.Token(context.Background(), "", "")
	require.NoError(t, err)
	assert.Equal(t, "login-access", tok)
	assert.EqualValues(t, 1, logins.Load())

	// Server rejecting even the fresh login token must NOT loop the browser.
	_, err = f.Token(context.Background(), "login-access", "")
	require.Error(t, err, "want give-up error when a freshly logged-in token is rejected")
	assert.EqualValues(t, 1, logins.Load(), "login loop")
}

// A 401 on a token this process just refreshed is the server refusing a
// credential that is valid by construction. A browser login produces the same
// kind of token — it can only cost the user a window
// (docs/tasks/02-401-body-discarded.md).
func TestNoBrowserWhenFreshTokenRejected(t *testing.T) {
	const challenge = `Bearer resource_metadata="https://x/.well-known/oauth-protected-resource", error="invalid_token"`
	as := newFakeAS(t)
	f := newTestFlow(t, as, t.TempDir())
	seedToken(t, f)

	var logins atomic.Int32
	f.loginFn = func(context.Context, *discovery, []string) (*Token, error) {
		logins.Add(1)
		return &Token{AccessToken: "login-access", Expiry: time.Now().Add(time.Hour)}, nil
	}

	refreshed, err := f.Token(context.Background(), "", challenge)
	require.NoError(t, err)
	assert.Equal(t, "access-1", refreshed, "the stale stored token must be refreshed first")

	_, err = f.Token(context.Background(), refreshed, challenge)
	require.Error(t, err, "a rejected fresh token must end the ladder")
	assert.Contains(t, err.Error(), "signing algorithm", "the message must be actionable")
	assert.Contains(t, err.Error(), "invalid_token", "and quote what the server said")
	assert.Zero(t, logins.Load(), "a browser cannot help here")
}

// The exception: a server calling the token *expired* describes something a
// new token still fixes (clock skew), so that rung stays open.
func TestExpiryChallengeStillEscalates(t *testing.T) {
	const challenge = `Bearer error="invalid_token", error_description="The access token expired"`
	as := newFakeAS(t)
	f := newTestFlow(t, as, t.TempDir())
	seedToken(t, f)

	var logins atomic.Int32
	f.loginFn = func(context.Context, *discovery, []string) (*Token, error) {
		logins.Add(1)
		return &Token{AccessToken: "login-access", Expiry: time.Now().Add(time.Hour)}, nil
	}

	refreshed, err := f.Token(context.Background(), "", challenge)
	require.NoError(t, err)
	tok, err := f.Token(context.Background(), refreshed, challenge)
	require.NoError(t, err)
	assert.Equal(t, "login-access", tok)
	assert.EqualValues(t, 1, logins.Load())

	// Still exactly one window: the login token being rejected too ends it.
	_, err = f.Token(context.Background(), "login-access", challenge)
	require.Error(t, err)
	assert.EqualValues(t, 1, logins.Load(), "login loop")
}

// An AS that issues no refresh token condemns the user to a browser login per
// restart. That must be said out loud at login, not discovered days later.
func TestLoginWarnsWhenNoRefreshToken(t *testing.T) {
	as := newFakeAS(t)
	// Each login needs its own token dir: a shared one would let the second
	// flow load the first's token and skip login entirely.
	login := func(t *testing.T, issued *Token) string {
		var warnings strings.Builder
		f := newTestFlow(t, as, t.TempDir())
		f.Warnf = func(format string, args ...any) { fmt.Fprintf(&warnings, format, args...) }
		f.loginFn = func(context.Context, *discovery, []string) (*Token, error) { return issued, nil }
		_, err := f.Token(context.Background(), "", "")
		require.NoError(t, err)
		return warnings.String()
	}

	out := login(t, &Token{AccessToken: "login-access", Expiry: time.Now().Add(time.Hour),
		Scopes: []string{"openid", "profile"}})
	assert.Contains(t, out, "no refresh_token")
	assert.Contains(t, out, "offline_access", "the warning must name the fix")
	assert.Contains(t, out, "openid profile", "and the scope actually granted")

	// The happy path stays quiet.
	assert.Empty(t, login(t, &Token{AccessToken: "login-access", RefreshToken: "login-refresh",
		Expiry: time.Now().Add(time.Hour)}))

	// With no Warnf wired the message must fall back to the debug log rather
	// than vanish — the CLI is the only thing that sets Warnf.
	var logged strings.Builder
	f := newTestFlow(t, newFakeAS(t), t.TempDir())
	f.Logf = func(format string, args ...any) { fmt.Fprintf(&logged, format, args...) }
	f.loginFn = func(context.Context, *discovery, []string) (*Token, error) {
		return &Token{AccessToken: "login-access", Expiry: time.Now().Add(time.Hour)}, nil
	}
	_, err := f.Token(context.Background(), "", "")
	require.NoError(t, err)
	assert.Contains(t, logged.String(), "no refresh_token")
}

// A refresh may come back with fewer scopes than the stored token carried —
// the AS is entitled to narrow them. The stored token must follow the AS,
// not the memory of what was once requested.
func TestRefreshAdoptsGrantedScopes(t *testing.T) {
	as := newFakeAS(t)
	as.grantedScope = "openid profile"
	f := newTestFlow(t, as, t.TempDir())

	key := flowKey(f)
	require.NoError(t, f.Store.Save(key, &Token{
		AccessToken: "access-0", RefreshToken: "refresh-0",
		Expiry: time.Now().Add(-time.Minute),
		Scopes: []string{"openid", "profile", "offline_access"},
	}))

	_, err := f.Token(context.Background(), "", "")
	require.NoError(t, err)
	stored, err := f.Store.Load(key)
	require.NoError(t, err)
	assert.Equal(t, []string{"openid", "profile"}, stored.Scopes)

	// Silence means "unchanged" (RFC 6749 §5.1), not "none". Needs its own AS:
	// the one above already rotated past refresh-0, and seedToken plants it.
	f2 := newTestFlow(t, newFakeAS(t), t.TempDir())
	key2 := seedToken(t, f2)
	_, err = f2.Token(context.Background(), "", "")
	require.NoError(t, err)
	stored2, err := f2.Store.Load(key2)
	require.NoError(t, err)
	assert.Empty(t, stored2.Scopes, "seeded token carried none; the AS said nothing")
}

// A refresh token goes back only to the server that issued it. When the
// MCP server's metadata starts naming another authorization server, the
// stored refresh token stays home and a login follows instead.
func TestRefreshTokenStaysWithItsIssuer(t *testing.T) {
	as := newFakeAS(t)
	f := newTestFlow(t, as, t.TempDir())
	var warnings []string
	f.Warnf = func(format string, args ...any) { warnings = append(warnings, fmt.Sprintf(format, args...)) }
	require.NoError(t, f.Store.Save(flowKey(f), &Token{
		AccessToken: "access-0", RefreshToken: "refresh-0",
		Expiry: time.Now().Add(-time.Minute), Issuer: "https://old-idp.example",
	}))
	var logins atomic.Int32
	f.loginFn = func(context.Context, *discovery, []string) (*Token, error) {
		logins.Add(1)
		return &Token{AccessToken: "login-access", RefreshToken: "login-refresh", Expiry: time.Now().Add(time.Hour)}, nil
	}

	tok, err := f.Token(context.Background(), "", "")
	require.NoError(t, err)
	assert.Equal(t, "login-access", tok)
	assert.Zero(t, as.refreshCalls.Load(), "the refresh token must not reach another issuer")
	assert.EqualValues(t, 1, logins.Load())
	require.Len(t, warnings, 1)
	assert.Contains(t, warnings[0], "issued by https://old-idp.example")

	// The same issuer, trailing slash aside, refreshes as usual.
	f2 := newTestFlow(t, newFakeAS(t), t.TempDir())
	require.NoError(t, f2.Store.Save(flowKey(f2), &Token{
		AccessToken: "access-0", RefreshToken: "refresh-0",
		Expiry: time.Now().Add(-time.Minute), Issuer: f2.Issuer + "/",
	}))
	tok, err = f2.Token(context.Background(), "", "")
	require.NoError(t, err)
	assert.Equal(t, "access-1", tok)
}

// -v output must never contain token material (04-oauth.md redaction AC).
func TestNoTokenMaterialInLogs(t *testing.T) {
	f := newTestFlow(t, newFakeAS(t), t.TempDir())
	logs := captureOutput(f)
	seedToken(t, f)

	_, err := f.Token(context.Background(), "", "")
	require.NoError(t, err)
	for _, l := range logs() {
		for _, secret := range []string{"access-", "refresh-"} {
			assert.NotContains(t, l, secret, "log line leaks token material")
		}
	}
}

// A token endpoint answer that is no OAuth response at all — a proxy's error
// page, a wrong URL — must name the URL and what came back, not leave the
// decoder's `invalid character '<'` alone.
func TestTokenEndpointNonOAuthAnswer(t *testing.T) {
	refresh := func(t *testing.T, status int) error {
		as := newFakeAS(t)
		as.tokenPage = status
		f := newTestFlow(t, as, t.TempDir())
		seedToken(t, f)
		_, err := f.Token(context.Background(), "", "")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "token endpoint "+as.srv.URL+"/token: ")
		return err
	}

	require.ErrorContains(t, refresh(t, http.StatusBadGateway), ": 502 text/html, not an OAuth error response")
	require.ErrorContains(t, refresh(t, http.StatusOK), ": 200 text/html, bad JSON: invalid character '<'")

	secret := "app-pass"
	as := newCCAS(t, "svc", secret)
	as.tokenPage = http.StatusBadGateway
	_, err := newCCFlow(t, as, t.TempDir(), "svc", &secret).Token(context.Background(), "", "")
	require.ErrorContains(t, err, "client_credentials grant for client test-client failed: token endpoint "+as.srv.URL+"/token: 502 text/html")
	assert.NotContains(t, err.Error(), "the IdP does not say which of", "no OAuth code, no guessing at causes")
}

// Unattended, every road to a browser ends in ErrLoginRequired: no token, a
// refresh the server refuses, no client at all.
func TestNoInteractive(t *testing.T) {
	flow := func(t *testing.T, as *fakeAS) *Flow {
		f := newTestFlow(t, as, t.TempDir())
		f.NoInteractive = true
		f.loginFn = func(context.Context, *discovery, []string) (*Token, error) {
			t.Error("the login must not start")
			return nil, errors.New("login")
		}
		return f
	}

	t.Run("no token", func(t *testing.T) {
		_, err := flow(t, newFakeAS(t)).Token(context.Background(), "", "")
		require.ErrorIs(t, err, ErrLoginRequired)
	})

	t.Run("refresh works", func(t *testing.T) {
		f := flow(t, newFakeAS(t))
		seedToken(t, f)
		tok, err := f.Token(context.Background(), "", "")
		require.NoError(t, err)
		assert.Equal(t, "access-1", tok)
	})

	t.Run("refresh refused", func(t *testing.T) {
		as := newFakeAS(t)
		as.alwaysInvalid = true
		f := flow(t, as)
		seedToken(t, f)
		_, err := f.Token(context.Background(), "", "")
		require.ErrorIs(t, err, ErrLoginRequired)
	})

	t.Run("no client", func(t *testing.T) {
		as := newFakeAS(t)
		as.dcr = true
		f := flow(t, as)
		f.ClientID = ""
		_, err := f.Token(context.Background(), "", "")
		require.ErrorIs(t, err, ErrLoginRequired)
		assert.Zero(t, as.registrations.Load(), "nothing is registered")
	})
}

// A command may run out of time while the authorization server is rotating the
// refresh token. The old one is spent by then, so the answer is still waited
// for and stored: the next command must not need a login.
func TestRefreshOutlivesCommand(t *testing.T) {
	as := newFakeAS(t)
	f := newTestFlow(t, as, t.TempDir())
	key := seedToken(t, f)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.HTTP = &http.Client{Transport: roundTripFn(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/token" {
			cancel()                          // the deadline, with the request on its way
			time.Sleep(20 * time.Millisecond) // let it take effect, if it is to
		}
		return http.DefaultTransport.RoundTrip(r)
	})}
	_, err := f.Token(ctx, "", "")
	require.NoError(t, err)
	stored, err := f.Store.Load(key)
	require.NoError(t, err)
	assert.Equal(t, "refresh-1", stored.RefreshToken)

	// Already late: nothing is sent, and the refresh token is still good.
	seedToken(t, f)
	f.cached = nil
	_, err = f.refresh(ctx, f.disco, "https://mcp.example.com/mcp", stored)
	require.ErrorIs(t, err, context.Canceled)
	assert.EqualValues(t, 1, as.refreshCalls.Load())
}

func TestOutlive(t *testing.T) {
	parent, cancelParent := context.WithCancel(context.Background())
	ctx, cancel := outlive(parent, 30*time.Millisecond)
	defer cancel()
	cancelParent()
	require.NoError(t, ctx.Err(), "not at once")
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("a server that never answers must not hold the command")
	}
}

type roundTripFn func(*http.Request) (*http.Response, error)

func (f roundTripFn) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
