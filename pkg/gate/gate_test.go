package gate

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// recorder is a server that notes the gate header of every request it gets.
type recorder struct {
	srv  *httptest.Server
	mu   sync.Mutex
	seen []string
}

func newRecorder(t *testing.T, next http.HandlerFunc) *recorder {
	rec := &recorder{}
	rec.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.mu.Lock()
		rec.seen = append(rec.seen, r.URL.Path+" gate="+r.Header.Get("X-Gate"))
		rec.mu.Unlock()
		if next != nil {
			next(w, r)
		}
	}))
	t.Cleanup(rec.srv.Close)
	return rec
}

func (r *recorder) requests() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.seen
}

var gateHeader = http.Header{"X-Gate": {"secret"}}

func TestClientSendsHeadersToOriginOnly(t *testing.T) {
	var server *recorder
	other := newRecorder(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/return" {
			http.Redirect(w, r, server.srv.URL+"/back", http.StatusFound)
		}
	})
	server = newRecorder(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/away":
			http.Redirect(w, r, other.srv.URL+"/landed", http.StatusFound)
		case "/around":
			http.Redirect(w, r, other.srv.URL+"/return", http.StatusFound)
		}
	})
	c, err := Client(&http.Client{}, server.srv.URL+"/mcp", gateHeader)
	require.NoError(t, err)

	get := func(u string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, u, nil)
		require.NoError(t, err)
		resp, err := c.Do(req)
		require.NoError(t, err)
		resp.Body.Close()
		assert.Empty(t, req.Header.Get("X-Gate"), "the caller's request must stay untouched")
	}
	get(server.srv.URL + "/mcp")
	get(other.srv.URL + "/elsewhere")
	get(server.srv.URL + "/away")
	get(server.srv.URL + "/around")

	assert.Equal(t, []string{"/mcp gate=secret", "/away gate=secret", "/around gate=secret", "/back gate=secret"}, server.requests(),
		"a redirect back to the origin gets the header again")
	assert.Equal(t, []string{"/elsewhere gate=", "/landed gate=", "/return gate="}, other.requests(),
		"another origin gets nothing, a redirect there included")
}

// The request's own header wins: a profile header must not double or
// override what the bridge sets (Authorization, Accept).
func TestClientKeepsRequestHeaders(t *testing.T) {
	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = r.Header }))
	defer srv.Close()
	c, err := Client(&http.Client{}, srv.URL, http.Header{"Authorization": {"Basic profile"}, "X-Multi": {"a", "b"}})
	require.NoError(t, err)

	req, err := http.NewRequest(http.MethodGet, srv.URL, nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer tok")
	resp, err := c.Do(req)
	require.NoError(t, err)
	resp.Body.Close()
	assert.Equal(t, []string{"Bearer tok"}, got.Values("Authorization"))
	assert.Equal(t, []string{"a", "b"}, got.Values("X-Multi"))
}

func TestClientWithoutHeaders(t *testing.T) {
	c := &http.Client{}
	got, err := Client(c, "https://mcp.example.com/mcp", nil)
	require.NoError(t, err)
	assert.Same(t, c, got)
}

func TestSameOrigin(t *testing.T) {
	u := func(s string) *url.URL { v, _ := url.Parse(s); return v }
	assert.True(t, sameOrigin(u("https://Host.example/a"), u("https://host.example:443/b")))
	assert.True(t, sameOrigin(u("http://127.0.0.1:80/a"), u("http://127.0.0.1/b")))
	assert.False(t, sameOrigin(u("https://host.example"), u("http://host.example")))
	assert.False(t, sameOrigin(u("https://host.example"), u("https://host.example:8443")))
	assert.False(t, sameOrigin(u("https://host.example"), u("https://other.example")))
}
