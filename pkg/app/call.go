// call and tools: one tool call, or the tool list, from the shell. Both run
// unattended — in scripts, under agents — so they never open a browser, end
// within a timeout, and keep stdout for the answer alone.

package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/vmkteam/mcpurl/pkg/mcp"
	"github.com/vmkteam/mcpurl/pkg/oauth"
	"github.com/vmkteam/mcpurl/pkg/redact"
)

const (
	methodCall = "tools/call"
	methodList = "tools/list"

	resultInputRequired = "input_required" // MCP 2026-07-28: the server wants to ask the user

	// Limits for ending the session.
	closeTimeout     = 2 * time.Second
	closeTimeoutLate = 500 * time.Millisecond // the command has already run out of its own
)

// ToolError is an error the server answered with — the tool's own, or a
// JSON-RPC one: it was reached, and the request is what needs fixing. The text
// is ready to print.
type ToolError struct{ text string }

func (e *ToolError) Error() string { return e.text }

// ErrUnknownTool is a tool name the server does not offer.
var ErrUnknownTool = errors.New("unknown tool")

// ToolRequest is what Call and Tools are asked for.
type ToolRequest struct {
	Tool    string          // Tools: "" = the server and all its tools
	Args    json.RawMessage // Call: a JSON object (ParseToolArgs), sent byte for byte
	JSON    bool            // print the server's JSON instead of a rendering
	Timeout time.Duration   // of the whole command; 0 = none
}

// ParseToolArgs checks that data is one JSON object and returns it untouched
// but for the space around it: decoding would turn int64 ids into floats.
// Empty data is an error — a pipe that produced nothing, not "no arguments".
func ParseToolArgs(data []byte) (json.RawMessage, error) {
	data = bytes.TrimSpace(data)
	switch {
	case len(data) == 0:
		return nil, errors.New("tool arguments are empty: want a JSON object")
	case !json.Valid(data):
		var v any
		return nil, fmt.Errorf("tool arguments are not valid JSON: %w", json.Unmarshal(data, &v))
	case data[0] != '{':
		return nil, errors.New("tool arguments must be a JSON object")
	}
	return data, nil
}

// Call calls one tool and writes the answer to out. What is not the answer —
// skipped blocks — goes to the message stream.
func (a *App) Call(ctx context.Context, out io.Writer, r ToolRequest) error {
	return a.session(ctx, methodCall+" "+r.Tool, r.Timeout, func(ctx context.Context, c *mcp.Caller, _ *mcp.Server) error {
		name, err := json.Marshal(r.Tool)
		if err != nil {
			return err
		}
		params := slices.Concat([]byte(`{"name":`), name, []byte(`,"arguments":`), r.Args, []byte(`}`))
		raw, err := c.Request(ctx, methodCall, params)
		var re *mcp.RPCError
		if errors.As(err, &re) {
			return a.toolError(r.Tool, methodCall+" "+r.Tool+": "+re.Error())
		}
		if err != nil {
			return err
		}
		return a.renderResult(out, r, raw)
	})
}

// Tools writes what the server offers: its instructions and its tools, or one
// tool in full.
func (a *App) Tools(ctx context.Context, out io.Writer, r ToolRequest) error {
	return a.session(ctx, methodList, r.Timeout, func(ctx context.Context, c *mcp.Caller, srv *mcp.Server) error {
		tools, err := listTools(ctx, c)
		if err != nil {
			return fmt.Errorf("%s: %w", methodList, err)
		}
		if r.Tool == "" {
			return a.renderTools(out, r, srv, tools)
		}
		names := make([]string, len(tools))
		for i, t := range tools {
			if names[i] = oneLine(t.Name); t.Name == r.Tool {
				return t.render(out, r.JSON)
			}
		}
		return fmt.Errorf("%w %q at %s (known: %s)", ErrUnknownTool, r.Tool, a.opts.Target, strings.Join(names, ", "))
	})
}

// session runs do between a handshake and the end of the session, all within
// timeout: waiting for the token lock counts as much as waiting for the
// answer. what names the request for the error that says it ran out.
func (a *App) session(ctx context.Context, what string, timeout time.Duration,
	do func(context.Context, *mcp.Caller, *mcp.Server) error) error {
	timedOut := fmt.Errorf("no answer to %s within %s", what, timeout)
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeoutCause(ctx, timeout, timedOut)
		defer cancel()
	}
	c := &mcp.Caller{Client: a.client(a.tokenProvider(true)), Version: a.opts.Version}
	defer func() { // after do has written the answer
		limit := closeTimeout
		if ctx.Err() != nil {
			limit = closeTimeoutLate
		}
		c.Close(limit)
	}()

	srv, err := c.Handshake(ctx)
	if err == nil {
		err = do(ctx, c, srv)
	}
	switch {
	case errors.Is(err, timedOut):
		return timedOut // the same words at whichever step it struck
	case errors.Is(err, oauth.ErrLoginRequired):
		return fmt.Errorf("%w — run: %s", err, a.hint("login"))
	}
	return err
}

// toolError adds the way to the tool's schema: the usual cure.
func (a *App) toolError(tool, text string) error {
	text = redact.Controls(redact.Tokens(strings.TrimRight(text, "\n")))
	return &ToolError{text: text + "\nsee: " + a.hint("tools", tool)}
}

// hint is a command line for the user to run against the same target.
func (a *App) hint(cmd string, args ...string) string {
	words := slices.Concat([]string{"mcpurl", cmd}, a.opts.HintFlags, []string{a.opts.Target}, args)
	for i, w := range words {
		words[i] = shellArg(w)
	}
	return strings.Join(words, " ")
}

// oneLine renders a name the server chose: it must not pass for a line of
// mcpurl's own.
func oneLine(s string) string { return strings.Join(strings.Fields(redact.Controls(s)), " ") }

// callResult is the part of a tools/call result mcpurl looks at.
type callResult struct {
	Content           []contentBlock   `json:"content"`
	StructuredContent *json.RawMessage `json:"structuredContent"` // nil for null, too
	IsError           bool             `json:"isError"`
	ResultType        string           `json:"resultType"`
}

type contentBlock struct {
	Type     string      `json:"type"`
	Text     string      `json:"text"`
	Data     string      `json:"data"` // image, audio: base64
	MIMEType string      `json:"mimeType"`
	URI      string      `json:"uri"`  // resource_link
	Size     json.Number `json:"size"` // resource_link
	Resource struct {
		URI      string `json:"uri"`
		MIMEType string `json:"mimeType"`
		Text     string `json:"text"`
		Blob     string `json:"blob"` // base64
	} `json:"resource"`

	malformed bool
}

// UnmarshalJSON lets one block of an unexpected shape through, marked, instead
// of failing the whole answer for it.
func (b *contentBlock) UnmarshalJSON(data []byte) error {
	type fields contentBlock // without this method
	var te *json.UnmarshalTypeError
	err := json.Unmarshal(data, (*fields)(b))
	if b.malformed = errors.As(err, &te); b.malformed {
		return nil
	}
	return err
}

func (a *App) renderResult(out io.Writer, r ToolRequest, raw json.RawMessage) error {
	if r.JSON {
		if err := writeLine(out, raw); err != nil {
			return err
		}
	}
	var res callResult
	var te *json.UnmarshalTypeError
	err := json.Unmarshal(raw, &res)
	if r.JSON && errors.As(err, &te) && te.Field != "" {
		err = nil // printed as it is; the fields that are right are still decoded
	}
	if err != nil {
		return fmt.Errorf("%s %s: unexpected result: %w", methodCall, r.Tool, err)
	}

	var text bytes.Buffer
	var skipped []string
	for _, b := range res.Content {
		if b.Type != "text" || b.malformed {
			skipped = append(skipped, b.describe())
			continue
		}
		if b.Text == "" {
			continue // not a text that would hide structuredContent
		}
		text.WriteString(b.Text)
		if !strings.HasSuffix(b.Text, "\n") {
			text.WriteByte('\n')
		}
	}
	if text.Len() == 0 && res.StructuredContent != nil {
		text.Write(*res.StructuredContent)
		text.WriteByte('\n')
	}

	if !r.JSON {
		for _, s := range skipped {
			fmt.Fprintf(a.msg, "skipped %s: use --json\n", s)
		}
	}
	switch {
	case res.ResultType == resultInputRequired:
		return a.toolError(r.Tool, r.Tool+" wants input from the user, which mcpurl cannot give: call it from an MCP client")
	case res.IsError && text.Len() == 0:
		return a.toolError(r.Tool, r.Tool+" reported an error without a text")
	case res.IsError:
		return a.toolError(r.Tool, text.String())
	case r.JSON:
		return nil
	}
	_, err = out.Write(text.Bytes())
	return err
}

// describe names a block that is not text: type, MIME type, size.
func (b contentBlock) describe() string {
	mime, uri, size := b.MIMEType, b.URI, b.Size.String()
	switch {
	case b.Data != "":
		size = base64Size(b.Data)
	case b.Resource.Blob != "":
		mime, uri, size = b.Resource.MIMEType, b.Resource.URI, base64Size(b.Resource.Blob)
	case b.Resource.URI != "":
		mime, uri, size = b.Resource.MIMEType, b.Resource.URI, strconv.Itoa(len(b.Resource.Text))
	}
	parts := []string{b.Type}
	if mime != "" {
		parts = append(parts, mime)
	}
	if uri != "" {
		parts = append(parts, uri)
	}
	if size != "" {
		parts = append(parts, size+" bytes")
	}
	return oneLine(strings.Join(parts, ", "))
}

// base64Size is the decoded size of s.
func base64Size(s string) string {
	return strconv.Itoa(base64.RawStdEncoding.DecodedLen(len(strings.TrimRight(s, "="))))
}

// tool is one entry of tools/list. raw is the entry as the server sent it.
type tool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
	Annotations struct {
		ReadOnly    bool `json:"readOnlyHint"`
		Destructive bool `json:"destructiveHint"`
	} `json:"annotations"`

	raw json.RawMessage
}

func (t *tool) UnmarshalJSON(data []byte) error {
	type fields tool // without this method
	t.raw = bytes.Clone(data)
	return json.Unmarshal(data, (*fields)(t))
}

// listTools follows nextCursor to the end. A cursor seen before would loop.
func listTools(ctx context.Context, c *mcp.Caller) ([]tool, error) {
	var tools []tool
	seen := map[string]bool{}
	var params struct {
		Cursor string `json:"cursor,omitempty"`
	}
	for {
		data, err := json.Marshal(params)
		if err != nil {
			return nil, err
		}
		raw, err := c.Request(ctx, methodList, data)
		if err != nil {
			return nil, err
		}
		var page struct {
			Tools      []tool `json:"tools"`
			NextCursor string `json:"nextCursor"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return nil, fmt.Errorf("unexpected result: %w", err)
		}
		tools = append(tools, page.Tools...)
		switch {
		case page.NextCursor == "":
			return tools, nil
		case seen[page.NextCursor]:
			return nil, fmt.Errorf("the server repeats the cursor %q", page.NextCursor)
		}
		seen[page.NextCursor] = true
		params.Cursor = page.NextCursor
	}
}

func (a *App) renderTools(out io.Writer, r ToolRequest, srv *mcp.Server, tools []tool) error {
	if r.JSON {
		entries := make([][]byte, len(tools))
		for i, t := range tools {
			entries[i] = t.raw
		}
		return writeLine(out, slices.Concat([]byte("["), bytes.Join(entries, []byte(",")), []byte("]")))
	}

	var b bytes.Buffer
	fmt.Fprintf(&b, "%s (protocol %s)\n\n", oneLine(srv.Name+" "+srv.Version), oneLine(srv.ProtocolVersion))
	if srv.Instructions != "" {
		fmt.Fprintf(&b, "%s\n\n", srv.Instructions)
	}
	if len(tools) == 0 {
		b.WriteString("No tools.\n")
	} else {
		fmt.Fprintf(&b, "Tools (details: %s <tool>):\n", a.hint("tools"))
	}
	for _, t := range tools {
		fmt.Fprintf(&b, "  %s(%s)%s\n", oneLine(t.Name), oneLine(strings.Join(t.args(), ", ")), t.hints())
		if s := firstSentence(t.Description); s != "" {
			fmt.Fprintf(&b, "      %s\n", s)
		}
	}
	_, err := io.WriteString(out, redact.Controls(b.String()))
	return err
}

func (t tool) render(out io.Writer, asJSON bool) error {
	if asJSON {
		return writeLine(out, t.raw)
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s%s\n", oneLine(t.Name), t.hints())
	if t.Description != "" {
		fmt.Fprintf(&b, "\n%s\n", strings.TrimRight(t.Description, "\n"))
	}
	if len(t.InputSchema) > 0 {
		b.WriteString("\nArguments (JSON Schema):\n")
		if err := json.Indent(&b, t.InputSchema, "", "  "); err != nil {
			return err
		}
		b.WriteByte('\n')
	}
	_, err := io.WriteString(out, redact.Controls(b.String()))
	return err
}

// hints renders the annotations the server declares, and only those: a tool
// without one is not thereby read-only.
func (t tool) hints() string {
	s := ""
	if t.Annotations.ReadOnly {
		s += "  read-only"
	}
	if t.Annotations.Destructive {
		s += "  destructive"
	}
	return s
}

// args lists the argument names in the server's order, required ones marked.
func (t tool) args() []string {
	var schema struct {
		Properties json.RawMessage `json:"properties"`
		Required   []string        `json:"required"`
	}
	if json.Unmarshal(t.InputSchema, &schema) != nil {
		return nil
	}
	names := objectKeys(schema.Properties)
	for i, name := range names {
		if slices.Contains(schema.Required, name) {
			names[i] += "*"
		}
	}
	return names
}

// objectKeys returns the keys of a JSON object in document order, which a map
// would lose.
func objectKeys(raw json.RawMessage) []string {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil
	}
	var keys []string
	for dec.More() {
		t, err := dec.Token()
		key, ok := t.(string)
		var value json.RawMessage
		if err != nil || !ok || dec.Decode(&value) != nil {
			break
		}
		keys = append(keys, key)
	}
	return keys
}

// sentenceEnd is a full stop (or ! ?) before a space; group 1 is the word it
// ends, to tell "e.g." from the end of a sentence.
var sentenceEnd = regexp.MustCompile(`(\S*)[.!?]\s`)

// firstSentence shortens a description to one line: the first sentence of its
// first paragraph.
func firstSentence(s string) string {
	s, _, _ = strings.Cut(strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n")), "\n\n")
	s = strings.Join(strings.Fields(s), " ")
	for _, m := range sentenceEnd.FindAllStringSubmatchIndex(s, -1) {
		word := strings.TrimLeft(strings.ToLower(s[m[2]:m[3]]), "(")
		if !slices.Contains([]string{"e.g", "i.e", "etc", "vs", "т.е", "т.д", "т.п", "напр"}, word) {
			return s[:m[1]-1]
		}
	}
	return s
}

func writeLine(w io.Writer, data []byte) error {
	_, err := w.Write(slices.Concat(data, []byte("\n")))
	return err
}

var shellSafe = regexp.MustCompile(`^[\w@%+=:,./-]+$`)

// shellArg quotes s for a command line the user is told to run.
func shellArg(s string) string {
	if shellSafe.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
