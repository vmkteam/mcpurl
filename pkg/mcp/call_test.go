package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// cutBody is a stream that delivers data and then runs into the deadline:
// expire is called by the read after it.
type cutBody struct {
	data   string
	expire func()
	ctx    context.Context
}

func (b *cutBody) Read(p []byte) (int, error) {
	if b.data == "" {
		b.expire()
		<-b.ctx.Done()
		return 0, b.ctx.Err()
	}
	n := copy(p, b.data)
	b.data = b.data[n:]
	return n, nil
}

func (b *cutBody) Close() error { return nil }

// The deadline may pass while a stream is still open after its answer. What
// the answer says then matters more than how long the server kept talking;
// without an answer the caller's own words for the deadline come back.
func TestRequestDeadline(t *testing.T) {
	late := errors.New("too late")
	request := func(events string) (string, error) {
		ctx, cancel := context.WithCancelCause(context.Background())
		defer cancel(nil)
		c := &Caller{Client: &Client{
			Endpoint: "https://example.com/mcp",
			HTTP: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": {"text/event-stream"}},
					Body:       &cutBody{data: events, expire: func() { cancel(late) }, ctx: r.Context()},
					Request:    r,
				}, nil
			})},
		}}
		raw, err := c.Request(ctx, "tools/list", nil)
		return string(raw), err
	}

	raw, err := request("data: {\"id\":1,\"result\":{\"tools\":[]}}\n\n")
	require.NoError(t, err)
	assert.JSONEq(t, `{"tools":[]}`, raw)

	_, err = request("data: {\"id\":1,\"error\":{\"code\":-32601,\"message\":\"no tools here\"}}\n\n")
	var re *RPCError
	require.ErrorAs(t, err, &re)
	assert.Equal(t, "JSON-RPC error -32601: no tools here", re.Error())

	_, err = request("data: {\"method\":\"notifications/progress\"}\n\n")
	assert.Equal(t, late, err)
	_, err = request("")
	assert.Equal(t, late, err)
}

type countingTokens struct{ calls int }

func (c *countingTokens) Token(context.Context, string, string) (string, error) {
	c.calls++
	return fmt.Sprintf("t%d", c.calls), nil
}

// Ending the session takes the token that worked. Asking for one could start a
// refresh, which the short limit then cuts off — and with it the rotated
// refresh token.
func TestCloseAsksForNoToken(t *testing.T) {
	var seen []string
	c := &Caller{Client: &Client{
		Endpoint: "https://example.com/mcp",
		Tokens:   &countingTokens{},
		HTTP: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			seen = append(seen, r.Method+" "+r.Header.Get("Authorization"))
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Mcp-Session-Id": {"s1"}},
				Body:       io.NopCloser(strings.NewReader(`{"id":1,"result":{}}`)),
				Request:    r,
			}, nil
		})},
	}}
	_, err := c.Request(context.Background(), "tools/list", nil)
	require.NoError(t, err)
	c.Close(time.Second)
	assert.Equal(t, []string{"POST Bearer t1", "DELETE Bearer t1"}, seen)
}

// Errors that do not come as a plain answer with our id, but are one.
func TestRequestErrorForms(t *testing.T) {
	for name, tt := range map[string]struct {
		status int
		body   string
		want   string
		rpc    bool
	}{
		"no id":             {200, `{"id":null,"error":{"code":-32700,"message":"parse error"}}`, "JSON-RPC error -32700: parse error", true},
		"in a 400":          {400, `{"id":1,"error":{"code":-32602,"message":"bad target"}}`, "JSON-RPC error -32602: bad target", true},
		"a result in a 400": {400, `{"id":1,"result":{}}`, "upstream HTTP 400", false},
		"in a 500":          {500, `{"id":1,"error":{"code":-32603,"message":"boom"}}`, "upstream HTTP 500", false},
		"in a 401":          {401, `{"id":1,"error":{"code":-32600,"message":"who"}}`, "upstream HTTP 401", false},
	} {
		t.Run(name, func(t *testing.T) {
			c := &Caller{Client: &Client{
				Endpoint: "https://example.com/mcp",
				HTTP: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: tt.status,
						Header:     http.Header{"Content-Type": {"application/json"}},
						Body:       io.NopCloser(strings.NewReader(tt.body)),
						Request:    r,
					}, nil
				})},
			}}
			_, err := c.Request(context.Background(), "tools/call", nil)
			require.ErrorContains(t, err, tt.want)
			var re *RPCError
			assert.Equal(t, tt.rpc, errors.As(err, &re))
		})
	}
}

// MCP forbids a null id, and a notification has none at all.
func TestRPCRequestEncode(t *testing.T) {
	for want, r := range map[string]rpcRequest{
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`: {Method: "notifications/initialized"},
		`{"jsonrpc":"2.0","id":7,"method":"m","params":{"b":9007199254740993,"a":"x<y && z"}}`: {
			ID: 7, Method: "m", Params: json.RawMessage(`{"b": 9007199254740993, "a": "x<y && z"}`)},
	} {
		got, err := r.encode()
		require.NoError(t, err)
		assert.Equal(t, want, string(got)) //nolint:testifylint // the text matters: numbers, key order, no escapes
	}
	_, err := rpcRequest{Method: "m", Params: json.RawMessage(`{`)}.encode()
	require.Error(t, err)
}

func TestRPCErrorData(t *testing.T) {
	for data, want := range map[string]string{
		``:                      "JSON-RPC error 7: m",
		`null`:                  "JSON-RPC error 7: m",
		`"use \"main\""`:        "JSON-RPC error 7: m\ndata: use \"main\"",
		`{"allowed": ["main"]}`: "JSON-RPC error 7: m\ndata: {\"allowed\": [\"main\"]}",
	} {
		assert.Equal(t, want, (&RPCError{Code: 7, Message: "m", Data: []byte(data)}).Error())
	}
}
