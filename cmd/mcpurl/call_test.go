package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vmkteam/mcpurl/pkg/oauth"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// stubMCP is an MCP server and its authorization server in one. Zero value
// fields give a server without sessions and auth, answering in JSON.
type stubMCP struct {
	srv *httptest.Server

	sse     bool   // answer as an event stream, noise before the answer
	stuck   bool   // DELETE is never answered
	session string // assigned on initialize
	token   string // the only accepted bearer; "" = no auth
	revoke  string // the first tools/call is refused, and token becomes this
	broken  int    // the MCP endpoint answers everything with this status
	idpDown int    // so does the token endpoint
	// answer returns the result or error member for a request after initialize.
	answer func(method string, params json.RawMessage) string
	// handle takes a tools/call over entirely.
	handle http.HandlerFunc

	mu       sync.Mutex
	seen     []string          // "initialize", "tools/call", "DELETE s1", "/token refresh_token", …
	params   []json.RawMessage // of every request after initialize
	initInfo json.RawMessage
}

const initResult = `"result":{"protocolVersion":"2025-06-18","serverInfo":{"name":"mysrv","version":"1.4.0"},"instructions":"call ` + "`help`" + ` first\n\n  <keep> this & that"}`

func newStub(t *testing.T, s *stubMCP) *stubMCP {
	t.Helper()
	t.Setenv("HOME", t.TempDir()) // tokens, locks, registrations
	t.Setenv("PATH", "")          // should a login start after all, it opens no browser
	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", s.mcp)
	mux.HandleFunc("/.well-known/oauth-protected-resource/mcp", func(w http.ResponseWriter, _ *http.Request) {
		s.note("discovery")
		s.reply(w, fmt.Sprintf(`{"resource":%q,"authorization_servers":[%q]}`, s.srv.URL+"/mcp", s.srv.URL))
	})
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		s.reply(w, fmt.Sprintf(`{"issuer":%[1]q,"authorization_endpoint":"%[1]s/auth","token_endpoint":"%[1]s/token",
			"registration_endpoint":"%[1]s/register","code_challenge_methods_supported":["S256"]}`, s.srv.URL))
	})
	mux.HandleFunc("/register", func(w http.ResponseWriter, _ *http.Request) {
		s.note("/register")
		w.WriteHeader(http.StatusCreated)
		w.Write([]byte(`{"client_id":"dyn"}`))
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		s.note("/token " + r.PostForm.Get("grant_type"))
		if s.idpDown != 0 {
			w.WriteHeader(s.idpDown)
			return
		}
		if r.PostForm.Get("refresh_token") == "spent" {
			w.WriteHeader(http.StatusBadRequest)
			s.reply(w, `{"error":"invalid_grant"}`)
			return
		}
		s.reply(w, fmt.Sprintf(`{"access_token":%q,"refresh_token":"r2","expires_in":300}`, s.bearer()))
	})
	s.srv = httptest.NewServer(mux)
	t.Cleanup(s.srv.Close)

	cfg := filepath.Join(t.TempDir(), "config.toml")
	require.NoError(t, os.WriteFile(cfg, fmt.Appendf(nil, "[profiles.mysrv]\nurl = %q\n\n[profiles.static]\nurl = %[1]q\nclientID = \"cli\"\n",
		s.srv.URL+"/mcp"), 0o600))
	t.Setenv("MCPURL_CONFIG", cfg)
	return s
}

func (s *stubMCP) note(what string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seen = append(s.seen, what)
}

func (s *stubMCP) bearer() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.token
}

// revoked makes the one refusal revoke asks for.
func (s *stubMCP) revoked() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.revoke == "" {
		return false
	}
	s.token, s.revoke = s.revoke, ""
	return true
}

func (s *stubMCP) requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.seen)
}

func (s *stubMCP) reply(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(body))
}

func (s *stubMCP) mcp(w http.ResponseWriter, r *http.Request) {
	if s.broken != 0 {
		w.WriteHeader(s.broken)
		return
	}
	if token := s.bearer(); token != "" && r.Header.Get("Authorization") != "Bearer "+token {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodPost {
		s.note(r.Method + " " + r.Header.Get("Mcp-Session-Id"))
		if s.stuck {
			<-r.Context().Done()
		}
		return
	}
	var msg struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	io.Copy(io.Discard, r.Body) // to the end: the server then notices a client that leaves
	if msg.Method == "tools/call" && s.revoked() {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	s.note(msg.Method)
	answer := initResult
	switch msg.Method {
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
		return
	case "initialize":
		s.initInfo = msg.Params
		if s.session != "" {
			w.Header().Set("Mcp-Session-Id", s.session)
		}
	default:
		s.mu.Lock()
		s.params = append(s.params, msg.Params)
		s.mu.Unlock()
		if s.handle != nil {
			s.handle(w, r)
			return
		}
		answer = s.answer(msg.Method, msg.Params)
	}
	body := fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,%s}`, msg.ID, answer)
	if !s.sse {
		s.reply(w, body)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}\n\n")
	fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"id\":%s,\"method\":\"sampling/createMessage\",\"params\":{}}\n\n", msg.ID)
	fmt.Fprintf(w, "data: %s\n\n", body)
}

func always(answer string) func(string, json.RawMessage) string {
	return func(string, json.RawMessage) string { return answer }
}

// cli runs a command line the way main does.
func cli(t *testing.T, stdin string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	dir := t.TempDir()
	open := func(name, content string) *os.File {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		f, err := os.OpenFile(path, os.O_RDWR, 0)
		require.NoError(t, err)
		return f
	}
	in, out, errOut := open("in", stdin), open("out", ""), open("err", "")
	oldIn, oldOut, oldErr := os.Stdin, os.Stdout, os.Stderr
	os.Stdin, os.Stdout, os.Stderr = in, out, errOut
	defer func() { os.Stdin, os.Stdout, os.Stderr = oldIn, oldOut, oldErr }()

	code = run(args)
	read := func(f *os.File) string {
		f.Close()
		data, err := os.ReadFile(f.Name())
		require.NoError(t, err)
		return string(data)
	}
	in.Close()
	return code, read(out), read(errOut)
}

func TestCallArguments(t *testing.T) {
	const (
		args = `{"id": 9007199254740993,  "q":"a<b  && c", "nested":{"z":1,"a":[1.0]}}`
		sent = `{"id":9007199254740993,"q":"a<b  && c","nested":{"z":1,"a":[1.0]}}`
	)
	for _, tt := range []struct {
		name  string
		stdin string
		args  []string
		want  string
	}{
		{"inline", "", []string{args}, sent},
		{"stdin", args + "\n", []string{"-"}, sent},
		{"none", "ignored", nil, "{}"},
		{"flags around", "", []string{args, "-json"}, sent},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := newStub(t, &stubMCP{answer: always(`"result":{"content":[{"type":"text","text":"ok"}]}`)})
			code, stdout, stderr := cli(t, tt.stdin, append([]string{"call", "--no-oauth", "@mysrv", `db "q"`}, tt.args...)...)
			assert.Equal(t, exitOK, code, stderr)
			assert.Contains(t, stdout, "ok")
			require.Len(t, s.params, 1)
			assert.Equal(t, `{"name":"db \"q\"","arguments":`+tt.want+`}`, string(s.params[0])) //nolint:testifylint // the text matters: numbers, key order, no escapes
			assert.JSONEq(t, `{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"mcpurl","version":"dev"}}`, string(s.initInfo))
			assert.Equal(t, []string{"initialize", "notifications/initialized", "tools/call"}, s.requests(), "no session: no DELETE, and no GET stream")
		})
	}
}

// What is not a JSON object is the caller's mistake, found before any traffic.
func TestCallUsageErrors(t *testing.T) {
	s := newStub(t, &stubMCP{})
	for _, tt := range []struct {
		name  string
		stdin string
		args  []string
	}{
		{"array", "", []string{"@mysrv", "t", "[]"}},
		{"string", "", []string{"@mysrv", "t", `"x"`}},
		{"broken", "", []string{"@mysrv", "t", "{"}},
		{"two objects", "", []string{"@mysrv", "t", "{}{}"}},
		{"empty argument", "", []string{"@mysrv", "t", ""}},
		{"empty stdin", "", []string{"@mysrv", "t", "-"}},
		{"no tool", "", []string{"@mysrv"}},
		{"too many", "", []string{"@mysrv", "t", "{}", "more"}},
		{"unknown profile", "", []string{"@nope", "t"}},
		{"negative timeout", "", []string{"--call-timeout", "-1s", "@mysrv", "t"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			code, stdout, stderr := cli(t, tt.stdin, append([]string{"call", "--no-oauth"}, tt.args...)...)
			assert.Equal(t, exitUsage, code)
			assert.Empty(t, stdout)
			assert.NotEmpty(t, stderr)
		})
	}
	assert.Empty(t, s.requests())
}

// Every kind of answer: what goes to stdout, what to stderr, and the exit
// code — with and without --json, as JSON and as an event stream in which a
// notification and a server request with the same id come first.
func TestCallOutput(t *testing.T) {
	const see = "see: mcpurl tools --no-oauth @mysrv db\n"
	for _, tt := range []struct {
		name       string
		answer     string
		code       int
		stdout     string
		stderr     string
		jsonStdout string // with --json; "" = none
		jsonStderr string
	}{
		{
			name:       "text blocks",
			answer:     `"result":{"content":[{"type":"text","text":"one"},{"type":"text","text":"two\n"}],"structuredContent":{"a":1}}`,
			stdout:     "one\ntwo\n",
			jsonStdout: `{"content":[{"type":"text","text":"one"},{"type":"text","text":"two\n"}],"structuredContent":{"a":1}}` + "\n",
		},
		{
			name:       "structured only",
			answer:     `"result":{"content":[],"structuredContent":{"id":9007199254740993, "b":[]}}`,
			stdout:     `{"id":9007199254740993, "b":[]}` + "\n",
			jsonStdout: `{"content":[],"structuredContent":{"id":9007199254740993, "b":[]}}` + "\n",
		},
		{
			name: "other blocks",
			answer: `"result":{"content":[{"type":"image","mimeType":"image/png","data":"aGVsbG8="},{"type":"text","text":"t"},` +
				`{"type":"resource","resource":{"uri":"file:///a.txt","mimeType":"text/plain","text":"abc"}},{"type":"resource_link","uri":"file:///b","size":7}]}`,
			stdout: "t\n",
			stderr: "skipped image, image/png, 5 bytes: use --json\n" +
				"skipped resource, text/plain, file:///a.txt, 3 bytes: use --json\n" +
				"skipped resource_link, file:///b, 7 bytes: use --json\n",
			jsonStdout: `{"content":[{"type":"image","mimeType":"image/png","data":"aGVsbG8="},{"type":"text","text":"t"},` +
				`{"type":"resource","resource":{"uri":"file:///a.txt","mimeType":"text/plain","text":"abc"}},{"type":"resource_link","uri":"file:///b","size":7}]}` + "\n",
		},
		{
			name:       "an empty text hides nothing",
			answer:     `"result":{"content":[{"type":"text","text":""}],"structuredContent":{"a":1}}`,
			stdout:     `{"a":1}` + "\n",
			jsonStdout: `{"content":[{"type":"text","text":""}],"structuredContent":{"a":1}}` + "\n",
		},
		{
			name:       "one malformed block",
			answer:     `"result":{"content":[{"type":"text","text":{}},{"type":"text","text":"t"}]}`,
			stdout:     "t\n",
			stderr:     "skipped text: use --json\n",
			jsonStdout: `{"content":[{"type":"text","text":{}},{"type":"text","text":"t"}]}` + "\n",
		},
		{
			name:       "nothing",
			answer:     `"result":{"content":[]}`,
			jsonStdout: `{"content":[]}` + "\n",
		},
		{
			name:       "item error in a batch is the server's own format",
			answer:     `"result":{"content":[{"type":"text","text":"{\"results\":[{\"error\":\"x\"}]}"}]}`,
			stdout:     `{"results":[{"error":"x"}]}` + "\n",
			jsonStdout: `{"content":[{"type":"text","text":"{\"results\":[{\"error\":\"x\"}]}"}]}` + "\n",
		},
		{
			name:       "tool error",
			code:       exitTool,
			answer:     `"result":{"isError":true,"content":[{"type":"text","text":"no such table"},{"type":"text","text":"try help"}]}`,
			stderr:     "no such table\ntry help\n" + see,
			jsonStdout: `{"isError":true,"content":[{"type":"text","text":"no such table"},{"type":"text","text":"try help"}]}` + "\n",
			jsonStderr: "no such table\ntry help\n" + see,
		},
		{
			name:       "tool error without a text",
			code:       exitTool,
			answer:     `"result":{"isError":true}`,
			stderr:     "db reported an error without a text\n" + see,
			jsonStdout: `{"isError":true}` + "\n",
			jsonStderr: "db reported an error without a text\n" + see,
		},
		{
			name: "tool error, hostile",
			code: exitTool,
			answer: `"result":{"isError":true,"content":[{"type":"text","text":"no\u001b[2J such\u0007 table, token eyJhbGciOiJub25lIn0.eyJzdWIiOiJhIn0"},` +
				`{"type":"image","mimeType":"x\nmcpurl: auth: login required"}]}`,
			stderr: "skipped image, x mcpurl: auth: login required: use --json\nno[2J such table, token [redacted JWT]\n" + see,
			jsonStdout: `{"isError":true,"content":[{"type":"text","text":"no\u001b[2J such\u0007 table, token eyJhbGciOiJub25lIn0.eyJzdWIiOiJhIn0"},` +
				`{"type":"image","mimeType":"x\nmcpurl: auth: login required"}]}` + "\n",
			jsonStderr: "no[2J such table, token [redacted JWT]\n" + see,
		},
		{
			name:       "JSON-RPC error",
			code:       exitTool,
			answer:     `"error":{"code":-32602,"message":"unknown target","data":{"allowed":["main"]}}`,
			stderr:     "tools/call db: JSON-RPC error -32602: unknown target\ndata: {\"allowed\":[\"main\"]}\n" + see,
			jsonStderr: "tools/call db: JSON-RPC error -32602: unknown target\ndata: {\"allowed\":[\"main\"]}\n" + see,
		},
		{
			name:       "input required",
			code:       exitTool,
			answer:     `"result":{"resultType":"input_required","inputRequests":{}}`,
			stderr:     "db wants input from the user, which mcpurl cannot give: call it from an MCP client\n" + see,
			jsonStdout: `{"resultType":"input_required","inputRequests":{}}` + "\n",
			jsonStderr: "db wants input from the user, which mcpurl cannot give: call it from an MCP client\n" + see,
		},
	} {
		for _, sse := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/sse=%v", tt.name, sse), func(t *testing.T) {
				newStub(t, &stubMCP{sse: sse, answer: always(tt.answer)})
				code, stdout, stderr := cli(t, "", "call", "--no-oauth", "@mysrv", "db")
				assert.Equal(t, tt.code, code)
				assert.Equal(t, tt.stdout, stdout)
				assert.Equal(t, tt.stderr, stderr)

				code, stdout, stderr = cli(t, "", "call", "--no-oauth", "--json", "@mysrv", "db")
				assert.Equal(t, tt.code, code)
				assert.Equal(t, tt.jsonStdout, stdout)
				assert.Equal(t, tt.jsonStderr, stderr)
			})
		}
	}
}

// No answer is an error, never an empty success.
func TestCallNoAnswer(t *testing.T) {
	sse := func(events string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, events)
		}
	}
	for _, tt := range []struct {
		name   string
		handle http.HandlerFunc
		want   string
	}{
		{"empty stream", sse(""), "ended without an answer"},
		{"only a server request with our id", sse("data: {\"id\":2,\"method\":\"ping\"}\n\n"), "ended without an answer"},
		{"someone else's answer", sse("data: {\"id\":7,\"result\":{}}\n\n"), "ended without an answer"},
		{"neither result nor error", sse("data: {\"id\":2}\n\n"), "neither a result nor an error"},
		{"null result", sse("data: {\"id\":2,\"result\":null}\n\n"), "neither a result nor an error"},
		{"accepted", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusAccepted) }, "ended without an answer"},
		{"HTTP 500", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "boom", http.StatusInternalServerError) }, "upstream HTTP 500: boom"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			newStub(t, &stubMCP{handle: tt.handle})
			for _, flag := range []string{"--json=false", "--json"} {
				code, stdout, stderr := cli(t, "", "call", "--no-oauth", flag, "@mysrv", "db")
				assert.Equal(t, exitTransport, code)
				assert.Empty(t, stdout)
				assert.Contains(t, stderr, tt.want)
			}
		})
	}

	t.Run("initialize refused", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			io.WriteString(w, `{"id":1,"error":{"code":-32600,"message":"unsupported version"}}`)
		}))
		defer srv.Close()
		t.Setenv("MCPURL_CONFIG", filepath.Join(t.TempDir(), "none.toml"))
		code, stdout, stderr := cli(t, "", "call", "--no-oauth", srv.URL, "db")
		assert.Equal(t, exitTransport, code, "no tool has been reached")
		assert.Empty(t, stdout)
		assert.Contains(t, stderr, "initialize: JSON-RPC error -32600: unsupported version")
	})
}

func TestCallTimeout(t *testing.T) {
	const answer = "data: {\"id\":2,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"late\"}]}}\n\n"
	hang := func(before string, wait time.Duration, after string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, before)
			w.(http.Flusher).Flush()
			select {
			case <-time.After(wait):
				io.WriteString(w, after)
			case <-r.Context().Done():
			}
		}
	}

	t.Run("a slow answer arrives", func(t *testing.T) {
		newStub(t, &stubMCP{handle: hang("", 400*time.Millisecond, answer)})
		code, stdout, stderr := cli(t, "", "call", "--no-oauth", "--call-timeout", "20s", "@mysrv", "db")
		assert.Equal(t, exitOK, code, stderr)
		assert.Equal(t, "late\n", stdout)
	})

	t.Run("no answer in time", func(t *testing.T) {
		s := newStub(t, &stubMCP{session: "s1", stuck: true, handle: hang("", time.Minute, "")})
		start := time.Now()
		code, stdout, stderr := cli(t, "", "call", "--no-oauth", "--call-timeout", "300ms", "@mysrv", "db")
		assert.Less(t, time.Since(start), 1300*time.Millisecond)
		assert.Equal(t, exitTransport, code)
		assert.Empty(t, stdout)
		assert.Equal(t, "mcpurl: no answer to tools/call db within 300ms\n", stderr)
		assert.Contains(t, s.requests(), "DELETE s1", "the session is ended after the deadline, too")
	})

	t.Run("a stream left open after the answer", func(t *testing.T) {
		newStub(t, &stubMCP{handle: hang(answer, time.Minute, "")})
		start := time.Now()
		code, stdout, _ := cli(t, "", "call", "--no-oauth", "--call-timeout", "0", "@mysrv", "db")
		assert.Less(t, time.Since(start), 5*time.Second)
		assert.Equal(t, exitOK, code)
		assert.Equal(t, "late\n", stdout)
	})
}

func TestCallEndsSession(t *testing.T) {
	for name, tt := range map[string]struct {
		answer string
		code   int
	}{
		"success":    {`"result":{"content":[]}`, exitOK},
		"tool error": {`"result":{"isError":true}`, exitTool},
	} {
		t.Run(name, func(t *testing.T) {
			s := newStub(t, &stubMCP{session: "s1", answer: always(tt.answer)})
			code, _, _ := cli(t, "", "call", "--no-oauth", "@mysrv", "db")
			assert.Equal(t, tt.code, code)
			assert.Equal(t, []string{"initialize", "notifications/initialized", "tools/call", "DELETE s1"}, s.requests())
		})
	}
}

// Unattended: a stored token is refreshed, a service account mints, and where
// only a login is left the command says so at once instead of waiting for a
// browser nobody sees.
func TestCallAuth(t *testing.T) {
	ok := always(`"result":{"content":[{"type":"text","text":"ok"}]}`)
	seed := func(t *testing.T, s *stubMCP, tok oauth.Token) {
		t.Helper()
		canonical, err := oauth.Canonicalize(s.srv.URL + "/mcp")
		require.NoError(t, err)
		require.NoError(t, (&oauth.FileStore{Dir: oauth.TokensDir()}).Save(oauth.Key(canonical, "cli"), &tok))
	}

	for _, target := range []string{"@mysrv", "@static"} { // without and with a client_id
		t.Run("login required "+target, func(t *testing.T) {
			s := newStub(t, &stubMCP{token: "good", answer: ok})
			start := time.Now()
			code, stdout, stderr := cli(t, "", "call", "--no-keychain", target, "db")
			assert.Less(t, time.Since(start), 5*time.Second)
			assert.Equal(t, exitAuth, code)
			assert.Empty(t, stdout)
			assert.Equal(t, "mcpurl: auth: login required — run: mcpurl login --no-keychain "+target+"\n", stderr)
			assert.Empty(t, s.requests(), "no discovery, no registration, no token request")
			assert.NoDirExists(t, oauth.ClientsDir())
		})
	}

	t.Run("refresh", func(t *testing.T) {
		s := newStub(t, &stubMCP{token: "good", answer: ok})
		seed(t, s, oauth.Token{AccessToken: "old", RefreshToken: "r1", Expiry: time.Now().Add(-time.Hour)})
		code, stdout, stderr := cli(t, "", "call", "--no-keychain", "@static", "db")
		assert.Equal(t, exitOK, code, stderr)
		assert.Equal(t, "ok\n", stdout)
		assert.Empty(t, stderr)
		assert.Contains(t, s.requests(), "/token refresh_token")
	})

	t.Run("client_credentials", func(t *testing.T) {
		s := newStub(t, &stubMCP{token: "good", answer: ok})
		t.Setenv("SVC_SECRET", "x")
		code, stdout, stderr := cli(t, "", "call", "--no-keychain", "--grant", "client_credentials", "--issuer", s.srv.URL,
			"--client-secret-env", "SVC_SECRET", "@static", "db")
		assert.Equal(t, exitOK, code, stderr)
		assert.Equal(t, "ok\n", stdout)
		assert.Contains(t, s.requests(), "/token client_credentials")
	})

	// The token expires while the session is open: refreshed, and sent again.
	t.Run("refused in the middle", func(t *testing.T) {
		s := newStub(t, &stubMCP{token: "good", revoke: "better", session: "s1", answer: ok})
		seed(t, s, oauth.Token{AccessToken: "good", RefreshToken: "r1", Expiry: time.Now().Add(time.Hour)})
		code, stdout, stderr := cli(t, "", "call", "--no-keychain", "@static", "db")
		assert.Equal(t, exitOK, code, stderr)
		assert.Equal(t, "ok\n", stdout)
		assert.Equal(t, []string{"initialize", "notifications/initialized", "discovery", "/token refresh_token", "tools/call", "DELETE s1"}, s.requests())
	})

	// With an expired token the refresh comes first and is what fails when the
	// server is down. That is not "login required": no login would help.
	for name, tt := range map[string]struct {
		broken  int // of stubMCP
		idpDown int
		refresh string
		grant   bool // client_credentials
		stop    bool // nobody listens
		want    int
	}{
		"server gone":              {refresh: "r1", stop: true, want: exitTransport},
		"server behind a dead hop": {broken: http.StatusBadGateway, refresh: "r1", want: exitTransport},
		"token endpoint down":      {idpDown: http.StatusBadGateway, refresh: "r1", want: exitTransport},
		"mint, server gone":        {grant: true, stop: true, want: exitTransport},
		"mint, endpoint down":      {idpDown: http.StatusBadGateway, grant: true, want: exitTransport},
		"refresh token spent":      {refresh: "spent", want: exitAuth},
		"mint refused":             {idpDown: http.StatusForbidden, grant: true, want: exitAuth},
	} {
		t.Run(name, func(t *testing.T) {
			s := newStub(t, &stubMCP{token: "good", answer: ok, broken: tt.broken, idpDown: tt.idpDown})
			args := []string{"call", "--no-keychain", "@static", "db"}
			if tt.grant {
				t.Setenv("SVC_SECRET", "x")
				args = append(args, "--grant", "client_credentials", "--issuer", s.srv.URL, "--client-secret-env", "SVC_SECRET")
			} else {
				seed(t, s, oauth.Token{AccessToken: "old", RefreshToken: tt.refresh, Expiry: time.Now().Add(-time.Hour)})
			}
			if tt.stop {
				s.srv.Close()
			}
			code, stdout, stderr := cli(t, "", args...)
			assert.Equal(t, tt.want, code, stderr)
			assert.Empty(t, stdout)
			assert.Equal(t, tt.want == exitAuth && !tt.grant, strings.Contains(stderr, "run: mcpurl login"), stderr)
		})
	}

	t.Run("refused without oauth", func(t *testing.T) {
		newStub(t, &stubMCP{token: "good", answer: ok})
		code, _, stderr := cli(t, "", "call", "--no-oauth", "@mysrv", "db")
		assert.Equal(t, exitAuth, code)
		assert.Contains(t, stderr, "upstream HTTP 401")
	})
}

const (
	toolQuery = `{"name":"db_query","description":"Read-only SQL (e.g. a report)\nagainst a database. Batches are fine.\n\nDetails.",` +
		`"annotations":{"readOnlyHint":true},"inputSchema":{"type":"object","properties":{"target":{"type":"string"},"queries":{"properties":{"x":{}}},"intent":{}},"required":["queries","target"]}}`
	toolDrop = `{"name":"drop","annotations":{"readOnlyHint":false,"destructiveHint":true},"inputSchema":{"type":"object"}}`
	toolHelp = `{"name":"help","description":"Cheat sheets","inputSchema":{"properties":{"names":{}}}}`
)

// paged serves the three tools on two pages.
func paged(_ string, params json.RawMessage) string {
	if strings.Contains(string(params), `"cursor":"p2"`) {
		return `"result":{"tools":[` + toolHelp + `]}`
	}
	return `"result":{"tools":[` + toolQuery + `,` + toolDrop + `],"nextCursor":"p2"}`
}

func TestTools(t *testing.T) {
	t.Run("list", func(t *testing.T) {
		s := newStub(t, &stubMCP{session: "s1", answer: paged})
		code, stdout, stderr := cli(t, "", "tools", "--no-oauth", "@mysrv")
		assert.Equal(t, exitOK, code)
		assert.Empty(t, stderr)
		assert.Equal(t, `mysrv 1.4.0 (protocol 2025-06-18)

call `+"`help`"+` first

  <keep> this & that

Tools (details: mcpurl tools --no-oauth @mysrv <tool>):
  db_query(target*, queries*, intent)  read-only
      Read-only SQL (e.g. a report) against a database.
  drop()  destructive
  help(names)
      Cheat sheets
`, stdout)
		assert.Equal(t, []string{"initialize", "notifications/initialized", "tools/list", "tools/list", "DELETE s1"}, s.requests())
	})

	t.Run("list as JSON", func(t *testing.T) {
		newStub(t, &stubMCP{answer: paged})
		code, stdout, stderr := cli(t, "", "tools", "--no-oauth", "--json", "@mysrv")
		assert.Equal(t, exitOK, code)
		assert.Empty(t, stderr)
		assert.Equal(t, "["+toolQuery+","+toolDrop+","+toolHelp+"]\n", stdout) //nolint:testifylint // byte for byte, not merely equal JSON
	})

	t.Run("one tool", func(t *testing.T) {
		newStub(t, &stubMCP{answer: paged})
		code, stdout, _ := cli(t, "", "tools", "--no-oauth", "@mysrv", "help")
		assert.Equal(t, exitOK, code)
		assert.Equal(t, `help

Cheat sheets

Arguments (JSON Schema):
{
  "properties": {
    "names": {}
  }
}
`, stdout)

		code, stdout, _ = cli(t, "", "tools", "--no-oauth", "--json", "@mysrv", "help")
		assert.Equal(t, exitOK, code)
		assert.Equal(t, toolHelp+"\n", stdout) //nolint:testifylint // byte for byte, not merely equal JSON
	})

	t.Run("unknown tool", func(t *testing.T) {
		newStub(t, &stubMCP{answer: paged})
		code, stdout, stderr := cli(t, "", "tools", "--no-oauth", "@mysrv", "nope")
		assert.Equal(t, exitUsage, code)
		assert.Empty(t, stdout)
		assert.Equal(t, "mcpurl: unknown tool \"nope\" at @mysrv (known: db_query, drop, help)\n", stderr)
	})

	t.Run("repeated cursor", func(t *testing.T) {
		s := newStub(t, &stubMCP{answer: always(`"result":{"tools":[],"nextCursor":"p"}`)})
		code, stdout, stderr := cli(t, "", "tools", "--no-oauth", "@mysrv")
		assert.Equal(t, exitTransport, code)
		assert.Empty(t, stdout)
		assert.Contains(t, stderr, `the server repeats the cursor "p"`)
		assert.Len(t, s.params, 2)
	})

	t.Run("no tools", func(t *testing.T) {
		newStub(t, &stubMCP{answer: always(`"result":{"tools":[]}`)})
		code, stdout, _ := cli(t, "", "tools", "--no-oauth", "@mysrv")
		assert.Equal(t, exitOK, code)
		assert.Contains(t, stdout, "No tools.\n")
	})
}

// What mcpurl tells the user to run reaches the same server the same way.
func TestHintFlags(t *testing.T) {
	newStub(t, &stubMCP{answer: always(`"result":{"isError":true}`)})
	_, _, stderr := cli(t, "", "call", "--no-oauth", "--allow-http", "--client-id", "a b", "--header", "X-Key: secret",
		"--timeout", "5s", "--json", "@mysrv", "it's")
	assert.Contains(t, stderr, `see: mcpurl tools --allow-http '--client-id=a b' --no-oauth @mysrv 'it'\''s'`+"\n")
	assert.NotContains(t, stderr, "secret")
}

func TestRulesCommand(t *testing.T) {
	newStub(t, &stubMCP{}) // a home of its own, two profiles
	code, stdout, stderr := cli(t, "", "rules", "print")
	assert.Equal(t, exitOK, code)
	assert.Contains(t, stdout, "Profiles: @mysrv, @static\n")
	assert.Empty(t, stderr)

	for _, args := range [][]string{{"rules"}, {"rules", "nope"}, {"rules", "print", "more"}, {"rules", "install"}} {
		code, stdout, stderr = cli(t, "", args...)
		assert.Equal(t, exitUsage, code, "%v", args) // install: no Claude Code in this home
		assert.Empty(t, stdout)
		assert.Contains(t, stderr, "mcpurl rules print")
	}

	require.NoError(t, os.Mkdir(filepath.Join(os.Getenv("HOME"), ".claude"), 0o700))
	code, _, stderr = cli(t, "", "rules", "install")
	assert.Equal(t, exitOK, code, stderr)
	code, _, stderr = cli(t, "", "rules", "uninstall")
	assert.Equal(t, exitOK, code, stderr)
}
