// Client is the HTTP side of the bridge: Streamable HTTP POST/GET/DELETE
// against a single MCP endpoint, SSE parsing and session state. It never
// inspects JSON-RPC payloads beyond compacting SSE-assembled bytes; protocol
// logic (initialize interception, re-init, replay) lives in bridge.go.

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/vmkteam/mcpurl/pkg/gate"
	"github.com/vmkteam/mcpurl/pkg/redact"
)

// TokenProvider supplies the Authorization bearer value.
//
// rejected is "" on the first call for a request; when the server answered
// 401 it is the token that was just rejected — the provider must not return
// it again (it refreshes, escalates to interactive login, or fails). If the
// rejected request carried no token at all, rejected is the marker "-": any
// non-empty value signals escalation, never a first call.
// challenge carries the WWW-Authenticate header of the 401 response, if any
// (used for RFC 9728 discovery).
type TokenProvider interface {
	Token(ctx context.Context, rejected, challenge string) (string, error)
}

// StaticToken is a TokenProvider for --bearer-env style fixed credentials.
type StaticToken string

func (t StaticToken) Token(_ context.Context, rejected, _ string) (string, error) {
	if rejected != "" {
		return "", errors.New("server rejected static bearer credentials")
	}
	return string(t), nil
}

// Bounds on what a failed response contributes to logs and errors: enough for
// a server's own diagnosis ("unexpected signature algorithm HS256"), small
// enough for one stderr line and a JSON-RPC message. Nothing renders more
// than bodyLineLimit, so capturing much beyond it only costs memory.
const (
	maxErrorBody  = 4 << 10  // captured into the error
	bodyLineLimit = 512      // rendered on a debug line or in an error
	maxDrain      = 64 << 10 // discarded to keep a connection reusable
)

// maxTokenCycles caps the 401 ladder. Terminating it is the TokenProvider's
// job (refresh, escalate, then fail); this is only the backstop against a
// provider that keeps issuing tokens the server keeps refusing.
const maxTokenCycles = 4

// HTTPError is returned by Post for non-2xx responses that the transport
// layer does not resolve itself. The body stays unexported: it holds raw wire
// bytes, and everything that renders them has to redact first — a reader
// outside this package would have no way to know that.
type HTTPError struct {
	Status      int
	ContentType string
	body        []byte
}

// Error appends the server's own explanation when there is one: a bare
// "upstream HTTP 401" sends the user to the server's logs for a diagnosis the
// server already wrote (docs/tasks/02-401-body-discarded.md).
func (e *HTTPError) Error() string {
	msg := fmt.Sprintf("upstream HTTP %d", e.Status)
	if s := bodySummary(e.ContentType, e.body); s != "" {
		msg += ": " + s
	}
	return msg
}

// AuthError wraps a TokenProvider failure — maps to exit code 3.
type AuthError struct{ Err error }

func (e *AuthError) Error() string { return "auth: " + e.Err.Error() }
func (e *AuthError) Unwrap() error { return e.Err }

// ErrNoStream is returned by Listen when the server does not offer a
// server→client stream (405, or 404 without an active session).
var ErrNoStream = errors.New("server does not offer a listening stream")

// ErrSessionExpired is returned when the server answered 404 to a request
// carrying a session id — the caller must re-initialize (MCP 2025-06-18).
var ErrSessionExpired = errors.New("session expired (HTTP 404)")

// Client talks Streamable HTTP to one MCP endpoint.
type Client struct {
	Endpoint string
	HTTP     *http.Client  // its CheckRedirect decides where a token may follow (pkg/gate)
	Tokens   TokenProvider // nil = no Authorization header
	Logf     func(format string, args ...any)

	mu          sync.Mutex
	sessionID   string
	protocolVer string
	lastEventID string
	goodToken   string // the last one the server accepted
}

// DefaultHTTPClient returns a client with connect/TLS timeouts only — no
// overall response timeout, long-running tools are legitimate.
func DefaultHTTPClient(connectTimeout time.Duration) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: connectTimeout}).DialContext,
			TLSHandshakeTimeout:   connectTimeout,
			MaxIdleConns:          10,
			IdleConnTimeout:       90 * time.Second,
			ExpectContinueTimeout: time.Second,
		},
	}
}

func (c *Client) debugf(format string, args ...any) {
	if c.Logf != nil {
		c.Logf(format, args...)
	}
}

// session returns the current Mcp-Session-Id ("" if none assigned).
func (c *Client) session() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sessionID
}

// clearSession drops the session id (server said 404 — bridge re-inits) and
// the SSE cursor: Last-Event-ID is per-stream, replaying an id from a dead
// session against the new one would ask the server to resume a foreign stream.
func (c *Client) clearSession() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sessionID = ""
	c.lastEventID = ""
}

// setProtocolVersion records the negotiated version; sent as
// MCP-Protocol-Version on subsequent requests.
func (c *Client) setProtocolVersion(v string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.protocolVer = v
}

// prepare sets what every request carries. Profile headers are not added
// here: they ride on the HTTP client (pkg/gate), which sends them to the
// endpoint's origin only — on a redirect away too.
func (c *Client) prepare(req *http.Request, token string) {
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	c.mu.Lock()
	if c.sessionID != "" {
		req.Header.Set("Mcp-Session-Id", c.sessionID)
	}
	if c.protocolVer != "" {
		// Spec spells it MCP-Protocol-Version; net/http canonicalizes the
		// wire form either way, headers are case-insensitive.
		req.Header.Set("Mcp-Protocol-Version", c.protocolVer)
	}
	c.mu.Unlock()
}

func (c *Client) captureSession(resp *http.Response) {
	id := resp.Header.Get("Mcp-Session-Id")
	if id == "" {
		return
	}
	// Spec: session id MUST be visible ASCII (0x21–0x7E); reject anything
	// else instead of echoing it back into a header on every request.
	for i := range len(id) {
		if id[i] < 0x21 || id[i] > 0x7E {
			c.debugf("ignoring invalid Mcp-Session-Id from server")
			return
		}
	}
	c.mu.Lock()
	c.sessionID = id
	c.mu.Unlock()
}

// token obtains a bearer value, cycling through the provider on rejection.
func (c *Client) token(ctx context.Context, rejected, challenge string) (string, error) {
	if c.Tokens == nil {
		return "", nil
	}
	return c.Tokens.Token(ctx, rejected, challenge)
}

// doAuthed obtains a token, performs the request built by build, and cycles
// the TokenProvider on 401 until the provider stops handing out new tokens.
// How far the ladder goes — refresh, interactive login, give up — is the
// provider's decision, not a fixed attempt count. Returns the first non-401
// response, or the last 401 with its body intact.
func (c *Client) doAuthed(ctx context.Context, build func(token string) (*http.Request, error)) (*http.Response, error) {
	token, err := c.token(ctx, "", "")
	if err != nil {
		return nil, &AuthError{Err: err}
	}
	for attempt := 0; ; attempt++ {
		req, err := build(token)
		if err != nil {
			return nil, err
		}
		resp, err := c.HTTP.Do(req)
		if err != nil {
			return nil, fmt.Errorf("%s %s: %w", req.Method, c.Endpoint, gate.Cause(err))
		}
		if resp.StatusCode/100 == 2 {
			c.logResponse(req.Method, resp, nil)
			c.mu.Lock()
			c.goodToken = token
			c.mu.Unlock()
			return resp, nil
		}
		// Buffer before anything reads: the log line here and the *HTTPError
		// a caller builds later must both see the body, and a response body
		// reads exactly once — that is how the 401 explanations disappeared.
		body := captureBody(resp)
		c.logResponse(req.Method, resp, body)
		if resp.StatusCode != http.StatusUnauthorized || c.Tokens == nil || attempt >= maxTokenCycles {
			return resp, nil
		}

		c.debugf("%s 401, cycling token (attempt %d)", req.Method, attempt+1)
		rejected := token
		if rejected == "" {
			rejected = "-" // anonymous rejection marker, see TokenProvider
		}
		next, terr := c.token(ctx, rejected, resp.Header.Get("WWW-Authenticate"))
		if terr != nil {
			// The provider gave up. Carry the 401 along: the server's own
			// diagnosis is the half of the message a user can act on.
			return nil, &AuthError{fmt.Errorf("%w (%w)", terr, httpError(resp, body))}
		}
		if next == token {
			// Contract violation (a rejected token must not come back);
			// replaying it would only fetch the same 401.
			c.debugf("token provider re-offered the rejected token, not retrying")
			return resp, nil
		}
		token = next
	}
}

// capturedBody is a body already buffered by captureBody. The marker keeps a
// second capture on the same response from re-reading (and re-allocating) the
// bytes the first one installed.
type capturedBody struct {
	io.Reader
	buf []byte
}

func (capturedBody) Close() error { return nil }

// captureBody buffers a bounded prefix of a failed response and puts it back
// as the body: the connection is released immediately and every later reader
// — debug log, newHTTPError, drain — sees the same bytes. The remainder is
// discarded rather than abandoned, so the connection returns to the idle pool
// instead of being torn down right before the retry that follows a 401.
func captureBody(resp *http.Response) []byte {
	if c, ok := resp.Body.(capturedBody); ok {
		return c.buf
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
	io.Copy(io.Discard, io.LimitReader(resp.Body, maxDrain)) //nolint:errcheck // keep-alive hygiene
	resp.Body.Close()                                        //nolint:errcheck // read side only
	resp.Body = capturedBody{bytes.NewReader(body), body}
	return body
}

// logResponse puts everything one response says on one debug line: status,
// content type, and — for a failed one, whose body the caller has captured —
// the challenge and a bounded body prefix. RFC 6750 §3 defines
// WWW-Authenticate as what the server tells an *unauthenticated* client: it
// carries no secret and must not be redacted.
func (c *Client) logResponse(method string, resp *http.Response, body []byte) {
	if c.Logf == nil {
		return
	}
	ct := resp.Header.Get("Content-Type")
	line := fmt.Sprintf("%s → %d %s", method, resp.StatusCode, ct)
	if challenge := resp.Header.Get("WWW-Authenticate"); challenge != "" {
		// The challenge itself is public, but its error_description is free
		// text a gateway may have pasted the rejected token into.
		line += ", WWW-Authenticate: " + redact.Tokens(challenge)
	}
	if s := bodySummary(ct, body); s != "" {
		line += ", body: " + s
	}
	c.debugf("%s", line)
}

// bodySummary renders a failed response body for a single-line log record or
// error message: whitespace-collapsed and truncated for textual types, a
// size/type placeholder for everything else — binary has no business on
// stderr, let alone inside a JSON-RPC string.
//
// The body is the server's text, not ours: it goes through redact.Tokens
// before anyone sees it, because gateways quote the credential they refused.
// Redaction runs before truncation so a token cannot be split across the cut.
func bodySummary(contentType string, body []byte) string {
	if len(body) == 0 {
		return ""
	}
	if contentType == "" {
		contentType = http.DetectContentType(body) // sloppy server, sniff it
	}
	if !textualType(contentType) {
		return fmt.Sprintf("<%d bytes of %s>", len(body), contentType)
	}
	s := strings.Join(strings.Fields(string(body)), " ") // collapses newlines
	s = redact.Controls(redact.Tokens(s))
	if len(s) > bodyLineLimit {
		s = s[:bodyLineLimit] + "…"
	}
	return strings.ToValidUTF8(s, "") // a cut rune, or plain junk, is not output
}

// textualType reports whether a Content-Type is safe to echo: text/*, JSON
// and any structured +json syntax (application/problem+json et al).
func textualType(contentType string) bool {
	mt := strings.ToLower(strings.TrimSpace(contentType))
	if i := strings.IndexByte(mt, ';'); i >= 0 {
		mt = strings.TrimSpace(mt[:i])
	}
	return strings.HasPrefix(mt, "text/") || mt == "application/json" || strings.HasSuffix(mt, "+json")
}

// Post sends one client→server JSON-RPC message. Every resulting
// server→client message (single JSON body or each SSE event) is compacted
// and passed to deliver. 401 is resolved via the TokenProvider; every other
// failure (including 429 — the bridge is transparent, rate limits must stay
// visible) returns *HTTPError or a transport error for the caller to
// surface.
func (c *Client) Post(ctx context.Context, payload []byte, deliver func([]byte)) error {
	resp, err := c.doAuthed(ctx, func(token string) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Endpoint, bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		c.prepare(req, token)
		c.debugf("POST %s (%d bytes)", c.Endpoint, len(payload))
		return req, nil
	})
	if err != nil {
		return err
	}
	return c.consumePost(resp, deliver)
}

func (c *Client) consumePost(resp *http.Response, deliver func([]byte)) error {
	c.captureSession(resp)

	switch {
	case resp.StatusCode == http.StatusAccepted:
		drain(resp)
		return nil
	case resp.StatusCode/100 != 2:
		return newHTTPError(resp)
	}
	defer resp.Body.Close()

	ct := resp.Header.Get("Content-Type")
	switch {
	case strings.HasPrefix(ct, "text/event-stream"):
		r := newSSEReader(resp.Body)
		for {
			ev, err := r.Next()
			if errors.Is(err, io.EOF) {
				return nil
			}
			if err != nil {
				return fmt.Errorf("reading POST stream: %w", err)
			}
			c.deliverCompact(ev.Data, deliver)
		}
	default: // application/json (or a server being sloppy about Content-Type)
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return fmt.Errorf("reading response: %w", err)
		}
		if len(bytes.TrimSpace(body)) == 0 {
			return nil // some servers 200 with empty body on notifications
		}
		// An unparseable single-message body must surface as an error so the
		// caller can answer the pending request (bridge synthesizes -32603) —
		// silently dropping it would hang the stdio client.
		if !c.deliverCompact(body, deliver) {
			return fmt.Errorf("upstream sent an invalid JSON body (%d bytes)", len(body))
		}
		return nil
	}
}

// newHTTPError captures a bounded body into the error and closes the response.
func newHTTPError(resp *http.Response) *HTTPError {
	return httpError(resp, captureBody(resp))
}

func httpError(resp *http.Response, body []byte) *HTTPError {
	return &HTTPError{
		Status:      resp.StatusCode,
		ContentType: resp.Header.Get("Content-Type"),
		body:        body,
	}
}

// deliverCompact validates a JSON payload, compacts it if it contains
// newlines (SSE multi-line data — forbidden on the stdio channel), and hands
// it over. Reports false for invalid JSON (logged; SSE callers drop and
// continue, the JSON-body caller turns it into an error).
func (c *Client) deliverCompact(data []byte, deliver func([]byte)) bool {
	if bytes.IndexByte(data, '\n') < 0 && json.Valid(data) {
		deliver(data) // common case: already compact enough for framing
		return true
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, data); err != nil {
		c.debugf("non-JSON server payload (%d bytes): %v", len(data), err)
		return false
	}
	deliver(buf.Bytes())
	return true
}

// Listen opens the server→client GET stream and delivers events until ctx is
// done, reconnecting with Last-Event-ID and exponential backoff (1s→30s cap)
// on stream drops. Returns ErrNoStream if the server answers 405/404, ctx.Err
// on cancellation.
func (c *Client) Listen(ctx context.Context, deliver func([]byte)) error {
	backoff := time.Second
	for {
		err := c.listenOnce(ctx, deliver)
		switch {
		case errors.Is(err, ErrNoStream), errors.Is(err, ErrSessionExpired):
			return err
		case ctx.Err() != nil:
			return ctx.Err()
		}
		if err != nil {
			c.debugf("GET stream: %v, reconnect in %s", err, backoff)
		} else {
			backoff = time.Second // stream worked; only the reconnect is delayed
			c.debugf("GET stream closed by server, reconnect in %s", backoff)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(jitter(backoff)):
		}
		if backoff *= 2; backoff > 30*time.Second {
			backoff = 30 * time.Second
		}
	}
}

func (c *Client) listenOnce(ctx context.Context, deliver func([]byte)) error {
	var hadSession bool
	resp, err := c.doAuthed(ctx, func(token string) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Endpoint, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "text/event-stream")
		c.prepare(req, token)
		hadSession = req.Header.Get("Mcp-Session-Id") != ""
		c.mu.Lock()
		if c.lastEventID != "" {
			req.Header.Set("Last-Event-ID", c.lastEventID)
		}
		c.mu.Unlock()
		return req, nil
	})
	if err != nil {
		return err
	}
	switch {
	case resp.StatusCode == http.StatusMethodNotAllowed:
		drain(resp)
		return ErrNoStream
	case resp.StatusCode == http.StatusNotFound:
		drain(resp)
		if hadSession {
			return ErrSessionExpired
		}
		return ErrNoStream
	case resp.StatusCode/100 != 2:
		return newHTTPError(resp)
	}
	c.captureSession(resp)
	c.debugf("GET stream open")

	r := newSSEReader(resp.Body)
	for {
		ev, err := r.Next()
		if err != nil {
			resp.Body.Close()
			if errors.Is(err, io.EOF) {
				return nil // server closed; caller reconnects
			}
			return err
		}
		if ev.ID != "" {
			c.mu.Lock()
			c.lastEventID = ev.ID
			c.mu.Unlock()
		}
		c.deliverCompact(ev.Data, deliver)
	}
}

// DeleteSession best-effort terminates the session (405 is allowed by spec).
func (c *Client) DeleteSession(ctx context.Context) {
	if c.session() == "" {
		return
	}
	if token, err := c.token(ctx, "", ""); err == nil {
		c.deleteSession(ctx, token)
	}
}

func (c *Client) deleteSession(ctx context.Context, token string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.Endpoint, nil)
	if err != nil {
		return
	}
	c.prepare(req, token)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		c.debugf("DELETE session: %v", gate.Cause(err))
		return
	}
	drain(resp)
	c.debugf("DELETE session → %d", resp.StatusCode)
}

func drain(resp *http.Response) {
	io.Copy(io.Discard, io.LimitReader(resp.Body, maxDrain)) //nolint:errcheck // keep-alive drain
	resp.Body.Close()
}

func jitter(d time.Duration) time.Duration {
	// ±25% deterministic-ish jitter is enough to de-sync reconnect storms.
	n := time.Now().UnixNano()
	return d + time.Duration(n%int64(d/2)) - d/4
}
