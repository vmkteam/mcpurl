// Caller is the request/response side of the transport: a handshake and single
// JSON-RPC requests, for the commands that ask a server something and exit
// (`mcpurl call`, `mcpurl tools`). It is a separate MCP client on the same
// Client — the bridge passes other people's messages through and never makes
// its own.

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/vmkteam/mcpurl/pkg/redact"
)

const (
	callerProtocol = "2025-06-18" // the revision mcpurl implements (03-transport.md)
	callerName     = "mcpurl"

	// streamGrace is how long a stream may stay open after the answer. Servers
	// close it at once, which keeps the connection for the next request; one
	// that does not must not hold the command until its timeout. About what a
	// new connection would cost.
	streamGrace = 100 * time.Millisecond
)

// Caller makes JSON-RPC requests of its own, one at a time.
type Caller struct {
	Client  *Client
	Version string // build identity for clientInfo

	id int
}

// Server is what a server says about itself in the initialize result.
type Server struct {
	Name            string
	Version         string
	ProtocolVersion string
	Instructions    string
}

// RPCError is a JSON-RPC error answer. Servers put the way out into Data
// (allowed targets, valid names), so Error renders it too.
type RPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
}

func (e *RPCError) Error() string {
	msg := fmt.Sprintf("JSON-RPC error %d: %s", e.Code, e.Message)
	if data := bytes.TrimSpace(e.Data); len(data) > 0 && !bytes.Equal(data, []byte("null")) {
		text := string(data)
		var s string
		if json.Unmarshal(data, &s) == nil {
			text = s
		}
		msg += "\ndata: " + text
	}
	return redact.Controls(redact.Tokens(msg))
}

// Handshake opens the session: initialize, then notifications/initialized.
func (c *Caller) Handshake(ctx context.Context) (*Server, error) {
	raw, err := c.Request(ctx, "initialize", map[string]any{
		"protocolVersion": callerProtocol,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": callerName, "version": c.Version},
	})
	var auth *AuthError
	if errors.As(err, &auth) {
		return nil, err // about the token, whatever request happened to need it
	}
	if err != nil {
		return nil, fmt.Errorf("initialize: %w", err)
	}
	var res struct {
		ServerInfo struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"serverInfo"`
		Instructions string `json:"instructions"`
	}
	if err = json.Unmarshal(raw, &res); err != nil {
		return nil, fmt.Errorf("initialize: unexpected result: %w", err)
	}
	version := negotiatedVersion(raw, callerProtocol)
	c.Client.setProtocolVersion(version)

	// Like the bridge: a server that mishandles the notification still answers
	// requests, and one that is gone fails the next request.
	note, err := rpcRequest{Method: "notifications/initialized"}.encode()
	if err != nil {
		return nil, err
	}
	if err = c.Client.Post(ctx, note, func([]byte) {}); err != nil {
		c.Client.debugf("initialized notification failed: %v", err)
	}
	return &Server{Name: res.ServerInfo.Name, Version: res.ServerInfo.Version,
		ProtocolVersion: version, Instructions: res.Instructions}, nil
}

// Request sends one request and returns its result, byte for byte as the
// server sent it. A json.RawMessage in params keeps its numbers and the order
// of its keys. An error answer is an
// *RPCError; a response that ends without an answer is an error as well, and
// one that ctx cut short is its cause.
func (c *Caller) Request(ctx context.Context, method string, params any) (json.RawMessage, error) {
	c.id++
	msg, err := rpcRequest{ID: c.id, Method: method, Params: params}.encode()
	if err != nil {
		return nil, err
	}
	id := strconv.Itoa(c.id)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var answer *rpcAnswer
	err = c.Client.Post(ctx, msg, func(msg []byte) {
		if answer != nil {
			return
		}
		if answer = parseAnswer(msg, id); answer != nil {
			time.AfterFunc(streamGrace, cancel)
		}
	})
	var he *HTTPError
	if errors.As(err, &he) && he.Status/100 == 4 && he.Status != http.StatusUnauthorized {
		// A server may put a JSON-RPC error into the body of a 4xx.
		if a := parseAnswer(he.body, id); a != nil && a.Error != nil {
			answer = a
		}
	}
	switch { // an answer counts, whatever became of the stream after it
	case answer == nil && ctx.Err() != nil:
		return nil, context.Cause(ctx) // the caller's words for it, if it has any
	case answer == nil && err != nil:
		return nil, err
	case answer == nil:
		return nil, errors.New("the response ended without an answer")
	case answer.Error != nil:
		return nil, answer.Error
	case answer.Result == nil || string(answer.Result) == "null":
		return nil, errors.New("the answer has neither a result nor an error")
	}
	return answer.Result, nil
}

// Close ends the session, if the server assigned one, waiting up to limit. It
// takes no context: it runs after the command's own has expired as well. And
// no new token: one that is about to expire is not worth a refresh here, which
// limit could cut short.
func (c *Caller) Close(limit time.Duration) {
	c.Client.mu.Lock()
	id, token := c.Client.sessionID, c.Client.goodToken
	c.Client.mu.Unlock()
	if id == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	c.Client.deleteSession(ctx, token)
}

type rpcAnswer struct {
	ID     json.RawMessage `json:"id"`
	Method json.RawMessage `json:"method"`
	Result json.RawMessage `json:"result"`
	Error  *RPCError       `json:"error"`
}

// parseAnswer returns msg if it answers request id, nil for anything else on
// the stream. The id alone does not tell: a server request has ids of its own,
// which may be the same number — but it has a method, and an answer has none.
// An error without an id is for a request the server could not make out: ours,
// since there is one at a time.
func parseAnswer(msg []byte, id string) *rpcAnswer {
	var a rpcAnswer
	if err := json.Unmarshal(msg, &a); err != nil || a.Method != nil {
		return nil
	}
	if noID := a.ID == nil || string(a.ID) == "null"; string(a.ID) != id && (!noID || a.Error == nil) {
		return nil
	}
	return &a
}

// rpcRequest is a JSON-RPC request, or a notification without an id.
type rpcRequest struct {
	Version string `json:"jsonrpc"`
	ID      int    `json:"id,omitempty"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

// encode leaves <, > and & as they are: json.Marshal would escape them inside
// a json.RawMessage, too, and make SQL unreadable in the server's log.
func (r rpcRequest) encode() ([]byte, error) {
	r.Version = "2.0"
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(r); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// negotiatedVersion is the protocolVersion an initialize result names, or
// fallback — the version that was asked for — when it names none.
func negotiatedVersion(result json.RawMessage, fallback string) string {
	var res struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if err := json.Unmarshal(result, &res); err != nil || res.ProtocolVersion == "" {
		return fallback
	}
	return res.ProtocolVersion
}
