package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/vmkteam/mcpurl/pkg/gate"
	"github.com/vmkteam/mcpurl/pkg/redact"
)

const expirySkew = 60 * time.Second // proactive refresh window (04-oauth.md)

// Flow implements mcp.TokenProvider: in-memory + stored-token fast path,
// flock-single-flight refresh with rotation, deterministic fallthrough to
// exactly one interactive login. This is the part mcp-remote got wrong.
// With Credentials it mints by the client_credentials grant instead, and
// never opens a browser (credentials.go).
type Flow struct {
	Endpoint     string   // MCP endpoint (canonicalized internally)
	ClientID     string   // empty = dynamic client registration (register.go)
	Scopes       []string // override; empty = discovery-driven
	Issuer       string   // override; skips RFC 9728
	CallbackPort int
	Credentials  *ClientCredentials // non-nil = client_credentials grant, no browser; needs ClientID
	// NoInteractive: never open a browser, for a command that runs unattended.
	// Refresh and mint work as usual; where only a login is left, Token fails
	// with ErrLoginRequired.
	NoInteractive bool
	Store         Store
	Clients       *ClientStore // dynamic registrations; nil = ClientsDir()
	LockDir       string       // default: LockDir()
	HTTP          *http.Client // nil = http.DefaultClient; carries the profile headers and the redirect rule (pkg/gate)
	Logf          func(format string, args ...any)
	Warnf         func(format string, args ...any) // operator-facing events; nil = Logf
	Msg           io.Writer                        // user-facing output (browser hint); nil = stderr

	discoMu sync.Mutex
	disco   *discovery

	mu     sync.Mutex // in-process single-flight (flock handles cross-process)
	cached *Token
	reg    *Registration // dynamic registration in use; nil with a configured ClientID
	// Tokens issued by our own refresh / login / mint in this process: if the
	// server rejects even those, escalate (refresh → login → give up), never
	// loop.
	lastRefreshed string
	lastLoggedIn  string
	lastMinted    string

	mintFail       *mintFailure // last refused mint, answered from memory for a while
	noExpiryWarned bool         // the AS's missing expires_in was reported

	// loginFn replaces browserLogin in tests — the only way to the browser.
	loginFn func(ctx context.Context, d *discovery, scopes []string) (*Token, error)
}

// ErrLoginRequired is Token's answer under NoInteractive when nothing but a
// browser login would help.
var ErrLoginRequired = errors.New("login required")

// resourceKey is the shared prologue of every Flow entry point: canonical
// endpoint URL, client_id, token-store key. Without a configured client_id
// it picks up a dynamic registration stored by an earlier run (one file read
// per process); with none it answers errNoClient — ensureClient registers.
// A registration that fails to load still yields canonical: Forget drops it.
// Caller holds f.mu.
func (f *Flow) resourceKey() (canonical, key string, err error) {
	canonical, err = Canonicalize(f.Endpoint)
	if err != nil {
		return "", "", err
	}
	if f.ClientID == "" && f.reg == nil {
		reg, err := f.clients().Load(f.clientKey(canonical))
		switch {
		case errors.Is(err, ErrNotFound):
			return canonical, "", errNoClient
		case err != nil:
			return canonical, "", err
		}
		f.reg = reg
	}
	return canonical, Key(canonical, f.identity()), nil
}

// identity is whom a stored token belongs to — the input of its store and
// lock key. For the browser login that is the client: the key existing tokens
// are stored under. A service profile shares URL and public client_id with
// the human profile of the same server, so its identity adds the grant, the
// account and where the secret comes from: a stored token is reused only by
// a profile that could have minted it itself. Keyed by less, a human and a
// robot would load each other's token (and a mint would drop the human's
// refresh token), and a profile with a wrong password would serve the token
// another profile of the same account minted. Caller holds f.mu.
func (f *Flow) identity() string {
	if f.Credentials == nil {
		return f.clientID()
	}
	c := f.Credentials
	return strings.Join([]string{f.clientID(), GrantClientCredentials, c.Username, c.SecretSource}, "\x00")
}

func (f *Flow) lockDir() string {
	if f.LockDir != "" {
		return f.LockDir
	}
	return LockDir()
}

func (f *Flow) httpc() *http.Client {
	if f.HTTP != nil {
		return f.HTTP
	}
	return http.DefaultClient
}

// tokenClient is httpc for token-endpoint requests: same transport and pool,
// but no redirects. On 307/308 http.Client re-sends the body — a password, a
// refresh token, an authorization code — to any Location, another host or
// plain http included; it strips only the Authorization header.
func (f *Flow) tokenClient() *http.Client {
	c := *f.httpc()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

func (f *Flow) debugf(format string, args ...any) {
	if f.Logf != nil {
		f.Logf(format, args...)
	}
}

// warnf reports what an operator must learn without -v (mirrors Bridge.warnf).
func (f *Flow) warnf(format string, args ...any) {
	if f.Warnf != nil {
		f.Warnf(format, args...)
		return
	}
	f.debugf(format, args...)
}

func (f *Flow) printf(format string, args ...any) {
	w := f.Msg
	if w == nil {
		w = os.Stderr
	}
	fmt.Fprintf(w, format+"\n", args...)
}

// Token implements streamable.TokenProvider (see its contract).
func (f *Flow) Token(ctx context.Context, rejected, challenge string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	token, err := f.token(ctx, rejected, challenge)
	if errors.Is(err, errClientGone) {
		// The dynamic registration was dropped, here or by another process:
		// this round picks up the current one or registers anew, and ends in
		// at most one login.
		token, err = f.token(ctx, rejected, challenge)
	}
	return token, err
}

// token is one round of Token, under f.mu.
func (f *Flow) token(ctx context.Context, rejected, challenge string) (string, error) {
	canonical, key, err := f.ensureClient(ctx, challenge)
	if err != nil {
		return "", err
	}

	// Fast path: nothing was rejected and we hold a fresh token. The
	// in-memory copy spares a store read per message (the keychain backend
	// shells out on every Load).
	if rejected == "" {
		if f.cached.Fresh(expirySkew) {
			return f.cached.AccessToken, nil
		}
		if t, err := f.Store.Load(key); err == nil && t.Fresh(expirySkew) {
			f.cached = t
			return t.AccessToken, nil
		}
	}

	var token string
	lockErr := WithLock(ctx, f.lockDir(), key, func() error {
		var err error
		token, err = f.obtain(ctx, key, canonical, rejected, challenge)
		return err
	})
	return token, lockErr
}

// obtain runs under both locks: reload → refresh → interactive, always
// persisting rotated refresh tokens.
func (f *Flow) obtain(ctx context.Context, key, canonical, rejected, challenge string) (string, error) {
	if f.clientReplaced(canonical) {
		f.leaveClient()
		return "", errClientGone
	}

	stored, err := f.Store.Load(key)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return "", err
	}

	// Another process may have refreshed while we waited for the lock.
	if stored.Fresh(expirySkew) && stored.AccessToken != rejected {
		f.cached = stored
		return stored.AccessToken, nil
	}

	if f.Credentials != nil {
		return f.obtainMinted(ctx, key, canonical, rejected, challenge)
	}

	ch := parseChallenge(challenge)

	// A 401 on a token this process just minted is not a stale credential: the
	// authorization server issues it happily and the resource server refuses
	// it (signing algorithm, audience/resource, issuer, clock). Another
	// refresh returns the same kind of token, and a browser login returns the
	// same kind again — the only thing an escalation buys the user here is a
	// pointless login window (docs/tasks/02-401-body-discarded.md).
	if f.selfIssued(rejected) && !ch.staleToken() {
		return "", rejectionError(ch, checksIssued)
	}

	// Nothing to refresh leaves only the login, and four requests of discovery
	// would not change that.
	if f.NoInteractive && (stored == nil || stored.RefreshToken == "") {
		return "", ErrLoginRequired
	}

	d, err := f.discover(ctx, challenge)
	if err != nil {
		return "", err
	}
	if f.foreignClient(d) {
		if f.NoInteractive {
			// Nothing is dropped behind the user's back: the metadata may be
			// wrong for a while, and the login decides anyway.
			return "", ErrLoginRequired
		}
		return "", f.dropClient(ctx, canonical, key, "registered at "+f.reg.Issuer+", not at "+d.AS.Issuer)
	}

	// Refresh — unless the rejected token came from our own refresh (then
	// refreshing again is pointless, escalate to login).
	if (rejected == "" || rejected != f.lastRefreshed) && f.refreshable(stored, d) {
		t, rerr := f.refresh(ctx, d, canonical, stored)
		switch {
		case rerr == nil:
			if serr := f.Store.Save(key, t); serr != nil {
				return "", fmt.Errorf("persisting refreshed token: %w", serr)
			}
			f.lastRefreshed = t.AccessToken
			f.cached = t
			f.debugf("token refreshed, expires %s", t.Expiry.Format(time.RFC3339))
			return t.AccessToken, nil
		case errors.Is(rerr, errInvalidGrant):
			f.debugf("refresh token invalid, falling through to interactive login")
			if derr := f.Store.Delete(key); derr != nil {
				f.debugf("deleting stale token: %v", derr)
			}
		case errors.Is(rerr, errInvalidClient) && f.reg != nil:
			// The server no longer knows the dynamic registration (a reset
			// base, an expired client): a static client_id has no such cure.
			return "", f.dropClient(ctx, canonical, key, d.AS.Issuer+" answers invalid_client")
		default:
			return "", fmt.Errorf("token refresh: %w", rerr)
		}
	}

	// Interactive login — at most one browser window per process, whatever the
	// challenge claims.
	if rejected != "" && rejected == f.lastLoggedIn {
		return "", rejectionError(ch, checksIssued)
	}
	t, err := f.loginAndSave(ctx, key, d, challenge)
	if err != nil {
		return "", err
	}
	return t.AccessToken, nil
}

// refreshable reports whether stored can be refreshed at the discovered
// authorization server. A refresh token goes back only to the server that
// issued it: discovery follows the MCP server's own metadata, and a server
// that starts naming another authorization server — compromised, or moved to
// a new IdP — must not collect it. A public client's refresh token needs no
// secret to be spent. The next step is a login there instead, in plain sight.
// Tokens stored before Issuer was recorded carry none and pass.
func (f *Flow) refreshable(stored *Token, d *discovery) bool {
	if stored == nil || stored.RefreshToken == "" {
		return false
	}
	if stored.Issuer != "" && !sameIssuer(stored.Issuer, d.AS.Issuer) {
		f.warnf("the stored refresh token was issued by %s, but discovery now names %s: not sending it there — a new login is needed",
			stored.Issuer, d.AS.Issuer)
		return false
	}
	return true
}

// selfIssued reports that the rejected token is one this process obtained —
// out of a refresh, a login or a mint — rather than one loaded from the
// store. The anonymous marker "-" (see mcp.TokenProvider) never matches: the
// fields only ever hold real access tokens.
func (f *Flow) selfIssued(rejected string) bool {
	return rejected != "" &&
		(rejected == f.lastRefreshed || rejected == f.lastLoggedIn || rejected == f.lastMinted)
}

// What a rejectionError tells the operator to compare between the servers.
const (
	checksIssued = "the token signing algorithm, the audience/resource, and the issuer"
	// A minted token gets no "expired" exception (see Flow.obtainMinted), so the
	// clocks — what that exception exists for — join the list instead.
	checksMinted = "the token signing algorithm, the audience/resource, the issuer, and the clocks of this machine, the IdP and the server"
)

// rejectionError names the disagreement instead of the symptom: the token is
// structurally valid by construction, so the two servers disagree about what
// a valid token looks like.
func rejectionError(ch bearerChallenge, checks string) error {
	msg := "server rejects freshly issued tokens; giving up — the authorization server and the resource server disagree (check " + checks + ")"
	if d := ch.detail(); d != "" {
		msg += "; server said: " + d
	}
	return errors.New(msg)
}

// loginAndSave runs the interactive flow (test hook aware), stamps and
// persists the result — the single post-login bookkeeping site.
func (f *Flow) loginAndSave(ctx context.Context, key string, d *discovery, challenge string) (*Token, error) {
	if f.NoInteractive {
		return nil, ErrLoginRequired
	}
	login := f.loginFn
	if login == nil {
		login = f.browserLogin
	}
	t, err := login(ctx, d, f.resolveScopes(d, challenge))
	if err != nil {
		return nil, err
	}
	t.Issuer, t.ClientID = d.AS.Issuer, f.clientID()
	// No refresh token means this login repeats on every restart once the
	// access token expires. Say so now: the alternative is the user meeting it
	// as a browser popup days later, with nothing to point at.
	if t.RefreshToken == "" {
		f.warnf("%s issued no refresh_token (granted scope: %s) — a new browser login will be needed once this one expires; add %s to the profile scopes, and enable it for client %s",
			d.AS.Issuer, strings.Join(t.Scopes, " "), scopeOffline, f.clientID())
	}
	if err := f.Store.Save(key, t); err != nil {
		return nil, fmt.Errorf("persisting token after login: %w", err)
	}
	f.lastLoggedIn = t.AccessToken
	f.cached = t
	return t, nil
}

const grantRefreshToken = "refresh_token"

var (
	errInvalidGrant  = errors.New("invalid_grant")
	errInvalidClient = errors.New("invalid_client")
)

// refresh POSTs the refresh_token grant by hand: oauth2.TokenSource cannot
// carry the RFC 8707 resource parameter, and we need rotated refresh tokens
// surfaced verbatim.
//
// Once sent, the request outlives ctx for a while: the server may have spent
// the old refresh token already, and the new one exists in this answer alone.
// A command that times out right here must not cost the user a login.
func (f *Flow) refresh(ctx context.Context, d *discovery, canonical string, stored *Token) (*Token, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := outlive(ctx, refreshGrace)
	defer cancel()
	tr, err := f.postToken(ctx, d.AS.TokenEndpoint, url.Values{
		"grant_type":      {grantRefreshToken},
		grantRefreshToken: {stored.RefreshToken},
		paramClientID:     {f.clientID()},
		paramResource:     {canonical},
	}, "")
	if err != nil {
		return nil, err // obtain tells invalid_grant / invalid_client apart via errors.Is
	}

	t := &Token{
		AccessToken:  tr.AccessToken,
		RefreshToken: stored.RefreshToken, // keep unless rotated
		Expiry:       tr.expiry(),
		Issuer:       d.AS.Issuer,
		ClientID:     f.clientID(),
		Scopes:       grantedScopes(tr.Scope, stored.Scopes),
	}
	if tr.RefreshToken != "" {
		t.RefreshToken = tr.RefreshToken // ALWAYS take the rotated one
	}
	return t, nil
}

// tokenResponse is a successful token-endpoint answer (RFC 6749 §5.1).
type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int64  `json:"expires_in"`
	Scope        string `json:"scope"`
}

// expiry turns the relative expires_in into the absolute time a stored Token
// carries; zero when the AS sent none.
func (r *tokenResponse) expiry() time.Time {
	if r.ExpiresIn <= 0 {
		return time.Time{}
	}
	return time.Now().Add(time.Duration(r.ExpiresIn) * time.Second)
}

// tokenEndpointError is a refused token request (RFC 6749 §5.2). Description
// is server free text: redact it before it reaches a message.
type tokenEndpointError struct {
	Endpoint    string
	Answer      string // status and media type, as answered renders them
	Status      int
	Code        string // the `error` field; "" when the body is not an OAuth error
	Description string
}

// Error names the OAuth error code. Without one, something other than the
// authorization server answered — a proxy, an error page, a wrong URL — and
// the URL with what came back is the diagnosis.
func (e *tokenEndpointError) Error() string {
	if e.Code == "" {
		return fmt.Sprintf("token endpoint %s: %s, not an OAuth error response", e.Endpoint, e.Answer)
	}
	return fmt.Sprintf("token endpoint HTTP %d (%s)", e.Status, e.Code)
}

// outage reports a 5xx that carries no OAuth error: the authorization server
// did not get to answer, a proxy in front of it did.
func (e *tokenEndpointError) outage() bool {
	return e.Code == "" && e.Status >= http.StatusInternalServerError
}

// Is lets errors.Is match the error codes obtain acts on, and any 5xx as
// ErrTransport: no login cures it.
func (e *tokenEndpointError) Is(target error) bool {
	if target == ErrTransport {
		return e.Status >= http.StatusInternalServerError
	}
	return (target == errInvalidGrant || target == errInvalidClient) && e.Code == target.Error()
}

// postToken POSTs a token request and decodes the answer — the one place
// refresh and the client_credentials mint talk to the token endpoint. A
// non-empty clientSecret authenticates the client with HTTP Basic.
func (f *Flow) postToken(ctx context.Context, endpoint string, form url.Values, clientSecret string) (*tokenResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if clientSecret != "" {
		// RFC 6749 §2.3.1: both parts form-urlencoded before base64 —
		// SetBasicAuth alone would garble a secret with ':' or '%' in it.
		req.SetBasicAuth(url.QueryEscape(f.clientID()), url.QueryEscape(clientSecret))
	}
	resp, err := f.tokenClient().Do(req)
	if err != nil {
		return nil, transportError{err}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, transportError{err}
	}

	if resp.StatusCode != http.StatusOK {
		var oe struct {
			Error            string `json:"error"`
			ErrorDescription string `json:"error_description"`
		}
		_ = json.Unmarshal(body, &oe)
		return nil, &tokenEndpointError{Endpoint: endpoint, Answer: answered(resp),
			Status: resp.StatusCode, Code: oe.Error, Description: oe.ErrorDescription}
	}

	var tr tokenResponse
	if err := json.Unmarshal(body, &tr); err != nil {
		return nil, fmt.Errorf("token endpoint %s: %s, bad JSON: %w", endpoint, answered(resp), err)
	}
	if tr.AccessToken == "" {
		return nil, fmt.Errorf("token endpoint %s: response has no access_token", endpoint)
	}
	return &tr, nil
}

// grantedScopes prefers the AS's `scope` response over what was requested —
// they differ whenever the AS silently drops scopes the client is not
// configured for (authentik intersects the request with the provider's scope
// mappings, so a requested offline_access can vanish). Storing the request
// would make the token claim capabilities it does not have. RFC 6749 §5.1
// permits omitting the field when it matches the request, hence the fallback.
func grantedScopes(respScope string, requested []string) []string {
	if respScope == "" {
		return requested
	}
	return strings.Fields(respScope)
}

// Login runs the interactive browser flow unconditionally (CLI `mcpurl
// login`), persisting the result. With Credentials it mints instead — no
// browser. It discovers the way Token does: with no 401 in hand, discovery
// asks the server for one (discoverPRM).
func (f *Flow) Login(ctx context.Context) (*Token, error) {
	canonical, err := Canonicalize(f.Endpoint)
	if err != nil {
		return nil, err
	}

	d, err := f.discover(ctx, "")
	if err != nil {
		return nil, err
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	_, key, err := f.ensureClient(ctx, "")
	if err == nil && f.foreignClient(d) {
		err = f.dropClient(ctx, canonical, key, "registered at "+f.reg.Issuer+", not at "+d.AS.Issuer)
		if errors.Is(err, errClientGone) {
			_, key, err = f.ensureClient(ctx, "")
		}
	}
	if err != nil {
		return nil, err
	}

	var out *Token
	lockErr := WithLock(ctx, f.lockDir(), key, func() error {
		var err error
		if f.Credentials != nil {
			out, err = f.mintAndSave(ctx, key, canonical, "")
		} else {
			out, err = f.loginAndSave(ctx, key, d, "")
		}
		return err
	})
	return out, lockErr
}

// probeChallenge is the spec's "unauthenticated MCP request": a POST to
// collect the WWW-Authenticate header (best effort — discovery falls back to
// the well-known URIs). The body is deliberately empty: auth middleware
// challenges before parsing; one that parses first answers 400 without a
// header, and the fallback runs as before. Returns the header ("" = none) and
// what answered, for the error should discovery find nothing.
func (f *Flow) probeChallenge(ctx context.Context, canonical string) (challenge string, answer error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, canonical, nil)
	if err != nil {
		return "", fmt.Errorf("probe POST: %w", err)
	}
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := f.httpc().Do(req)
	if err != nil {
		return "", transportError{fmt.Errorf("probe POST: %w", gate.Cause(err))}
	}
	challenge = resp.Header.Get("WWW-Authenticate")
	body, _ := io.ReadAll(io.LimitReader(resp.Body, probeBodyLimit))
	resp.Body.Close()
	// The probe's own 401 explains as much as the bridge's does — dropping it
	// is what sends users to the server's logs for a diagnosis they were
	// already handed. %q keeps it to one line and escapes anything binary;
	// only the logged copy is redacted, discovery still gets the raw header.
	f.debugf("challenge probe → %d, WWW-Authenticate: %q, body: %.512q",
		resp.StatusCode, redact.Tokens(challenge), redact.Tokens(string(body)))
	answer = fmt.Errorf("probe POST → %d", resp.StatusCode)
	if resp.StatusCode >= http.StatusInternalServerError {
		answer = transportError{answer}
	}
	return challenge, answer
}

// probeBodyLimit doubles as the keep-alive drain bound (see drainBody).
const probeBodyLimit = 4 << 10

// drainBody discards a bounded remainder and closes (keep-alive hygiene).
func drainBody(resp *http.Response) {
	io.Copy(io.Discard, io.LimitReader(resp.Body, probeBodyLimit))
	resp.Body.Close()
}
