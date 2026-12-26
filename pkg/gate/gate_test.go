package gate

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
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
	c.CheckRedirect = nil // follow anywhere, as metadata requests may: the headers stay behind regardless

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

// What a POST with a token, a session id and a body does on every kind of
// redirect — with profile headers or without. A refused one makes no request
// to the target at all, and the error names the URL to configure.
func TestClientRedirects(t *testing.T) {
	var got []string
	target := func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got = append(got, fmt.Sprintf("%s %s session=%s %s", r.Method, r.Header.Get("Authorization"), r.Header.Get("Mcp-Session-Id"), body))
		w.WriteHeader(http.StatusAccepted)
	}
	other := httptest.NewServer(http.HandlerFunc(target))
	defer other.Close()
	var status int
	var location string
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/mcp/" {
			target(w, r)
			return
		}
		w.Header().Set("Location", location)
		w.WriteHeader(status)
	})
	plain, secure := httptest.NewServer(handler), httptest.NewTLSServer(handler)
	defer plain.Close()
	defer secure.Close()
	otherHost := strings.Replace(other.URL, "127.0.0.1", "localhost", 1)

	for _, tc := range []struct {
		name     string
		srv      *httptest.Server
		statuses []int
		location string
		wantErr  string // "" = followed
	}{
		{"same origin, method kept", plain, []int{307, 308}, "/mcp/", ""},
		{"same origin, method lost", plain, []int{301, 302, 303}, "/mcp/",
			"redirect to " + plain.URL + "/mcp/ not followed: it would turn the POST into a GET"},
		{"another port", plain, []int{301, 302, 303, 307, 308}, other.URL + "/mcp?token=s3cret",
			"redirect to " + other.URL + "/mcp not followed: it is another origin"},
		{"another host", plain, []int{301, 302, 303, 307, 308}, otherHost + "/mcp",
			"redirect to " + otherHost + "/mcp not followed: it is another origin"},
		{"https to http", secure, []int{301, 302, 303, 307, 308}, other.URL + "/mcp/",
			"redirect to " + other.URL + "/mcp/ not followed: it is plain http; configure " + secure.URL + "/mcp/ instead"},
	} {
		for _, status = range tc.statuses {
			for _, headers := range []http.Header{nil, gateHeader} {
				t.Run(fmt.Sprintf("%s/%d/%d headers", tc.name, status, len(headers)), func(t *testing.T) {
					got, location = nil, tc.location
					c, err := Client(tc.srv.Client(), tc.srv.URL+"/mcp", headers)
					require.NoError(t, err)
					req, err := http.NewRequest(http.MethodPost, tc.srv.URL+"/mcp", strings.NewReader("body"))
					require.NoError(t, err)
					req.Header.Set("Authorization", "Bearer tok")
					req.Header.Set("Mcp-Session-Id", "s1")

					resp, err := c.Do(req)
					if tc.wantErr == "" {
						require.NoError(t, err)
						resp.Body.Close()
						assert.Equal(t, []string{"POST Bearer tok session=s1 body"}, got)
						return
					}
					err = Cause(err)
					require.ErrorContains(t, err, fmt.Sprintf("HTTP %d %s", status, tc.wantErr))
					assert.NotContains(t, err.Error(), "s3cret")
					assert.Empty(t, got, "the target must not be contacted")
				})
			}
		}
	}
}

func TestClientRedirectLoop(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Redirect(w, r, "/mcp", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	c, err := Client(&http.Client{}, srv.URL+"/mcp", nil)
	require.NoError(t, err)
	_, err = c.Get(srv.URL + "/mcp") //nolint:bodyclose // an error: the client closed it
	require.ErrorContains(t, err, "stopped after 10 redirects")
	assert.EqualValues(t, maxRedirects, hits.Load())
}

func TestSameOrigin(t *testing.T) {
	u := func(s string) *url.URL { v, _ := url.Parse(s); return v }
	assert.True(t, sameOrigin(u("https://Host.example/a"), u("https://host.example:443/b")))
	assert.True(t, sameOrigin(u("http://127.0.0.1:80/a"), u("http://127.0.0.1/b")))
	assert.False(t, sameOrigin(u("https://host.example"), u("http://host.example")))
	assert.False(t, sameOrigin(u("https://host.example"), u("https://host.example:8443")))
	assert.False(t, sameOrigin(u("https://host.example"), u("https://other.example")))
}
