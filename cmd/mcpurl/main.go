// mcpurl bridges stdio MCP clients (Claude Desktop, Cursor, Windsurf, Claude
// Code) to remote Streamable HTTP MCP servers, with OAuth 2.1 handled
// locally: browser PKCE for people, the client_credentials grant for service
// accounts on headless machines.
//
// This package is the CLI shell only: flags, dispatch, exit codes, signals.
// The application logic lives in pkg/app.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/vmkteam/mcpurl/pkg/app"
)

const appName = "mcpurl"

// clientHelp is the --client flag help, derived from the one supported list.
var clientHelp = "target MCP client: " + strings.Join(app.Clients(), "|")

var version = "dev" // stamped via -ldflags "-X main.version=…"

// Exit codes (02-cli.md).
const (
	exitOK        = 0
	exitTransport = 1
	exitUsage     = 2
	exitAuth      = 3
	exitTool      = 4 // call: the tool answered with an error
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		usage()
		return exitUsage
	}
	switch args[0] {
	case "login":
		return cmdLogin(args[1:])
	case "logout":
		return cmdLogout(args[1:])
	case "token":
		return cmdToken(args[1:])
	case "call":
		return cmdCall(args[1:])
	case "tools":
		return cmdTools(args[1:])
	case "rules":
		return cmdRules(args[1:])
	case "show":
		return cmdShow(args[1:])
	case "claude-config":
		return cmdClaudeConfig(args[1:])
	case "install":
		return cmdInstall(args[1:])
	case "uninstall":
		return cmdUninstall(args[1:])
	case "version":
		fmt.Fprintln(os.Stdout, appName, version)
		return exitOK
	case "help", "-h", "--help":
		usage()
		return exitOK
	default:
		return cmdBridge(args)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `mcpurl — stdio ↔ Streamable HTTP MCP bridge with local OAuth 2.1: browser
PKCE login, or client_credentials for service accounts.

Usage:
  mcpurl [flags] <url | @profile>          run the stdio bridge (default)
  mcpurl login  [flags] <url | @profile>   interactive browser PKCE login
                                           (client_credentials: mint a token)
  mcpurl logout <url | @profile | --all>   drop stored tokens and client registration
  mcpurl token  [flags] <url | @profile>   print access_token (refreshed or re-minted)
  mcpurl tools  [flags] <url | @profile> [tool]
                                           the server's instructions and tools,
                                           or one tool with its schema
  mcpurl call   [flags] <url | @profile> <tool> ['<JSON object>' | -]
                                           call one tool, answer to stdout
                                           ("-" reads the arguments from stdin)
  mcpurl rules  print | install | uninstall
                                           tell Claude Code about call and tools:
                                           a block in ~/.claude/CLAUDE.md
  mcpurl show   [name]                     list profiles / show one (no secrets)
  mcpurl claude-config <url | @profile>    print MCP client config snippets
  mcpurl install   [flags] <url | @profile>
                                           write the entry into the MCP client's
                                           config (persists/updates the profile)
  mcpurl uninstall <name | @profile> [--client ...]
                                           remove the entry, its profile and its
                                           stored tokens
  mcpurl version

Profiles: ~/.config/mcpurl/config.toml (MCPURL_CONFIG overrides). The "@" is
optional everywhere — "@mysrv" and "mysrv" are the same target. Run
'mcpurl <cmd> -h' for flags.

Exit codes: 0 ok, 1 server unreachable or timeout, 2 usage or bad profile,
3 login required or refused, 4 the called tool returned an error.

Service accounts (no browser): grant = "client_credentials" in the profile,
with clientID, issuer, and username + passwordFile|passwordEnv (authentik) or
clientSecretFile|clientSecretEnv — or the matching --grant / --username /
--password-file / ... flags.`)
}

func fail(code int, err error) int {
	fmt.Fprintln(os.Stderr, appName+":", err)
	return code
}

func signalCtx() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

// stringList is a repeatable string flag ("--header K:V --header K2:V2").
type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ", ") }
func (l *stringList) Set(v string) error { *l = append(*l, v); return nil }

// commaList splits a "a, b,c" flag value into trimmed items.
type commaList []string

func (l *commaList) String() string { return strings.Join(*l, ",") }
func (l *commaList) Set(v string) error {
	*l = nil
	for _, s := range strings.Split(v, ",") {
		*l = append(*l, strings.TrimSpace(s))
	}
	return nil
}

// newFlagSet binds flags directly into app.Options — no mirror struct.
func newFlagSet(name string, o *app.Options) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.StringVar(&o.ClientID, "client-id", "", "OAuth client_id (overrides profile)")
	fs.Var((*commaList)(&o.Scopes), "scopes", "comma-separated OAuth scopes override")
	fs.IntVar(&o.CallbackPort, "callback-port", 0, "loopback port for the OAuth callback (default 18075)")
	fs.StringVar(&o.Issuer, "issuer", "", "skip RFC 9728 discovery, use this authorization server")
	fs.Var((*stringList)(&o.Headers), "header", "extra HTTP header K:V, repeatable; $VAR expanded")
	fs.StringVar(&o.BearerEnv, "bearer-env", "", "static bearer from env var (MY_<NAME> checked first); disables OAuth")
	fs.StringVar(&o.Grant, "grant", "", "client_credentials: service account, no browser (default: browser PKCE login)")
	fs.StringVar(&o.Username, "username", "", "client_credentials: service account name (authentik); omit for a client secret")
	fs.StringVar(&o.PasswordFile, "password-file", "", "client_credentials: file holding the account's app password")
	fs.StringVar(&o.PasswordEnv, "password-env", "", "client_credentials: env var holding the app password (MY_<NAME> checked first)")
	fs.StringVar(&o.ClientSecretFile, "client-secret-file", "", "client_credentials: file holding the client secret")
	fs.StringVar(&o.ClientSecretEnv, "client-secret-env", "", "client_credentials: env var holding the client secret (MY_<NAME> checked first)")
	fs.BoolVar(&o.NoOAuth, "no-oauth", false, "never attempt OAuth (fail on 401)")
	fs.BoolVar(&o.NoKeychain, "no-keychain", false, "force file token store")
	fs.BoolVar(&o.NoSSE, "no-sse", false, "don't open the GET listening stream")
	fs.BoolVar(&o.AllowHTTP, "allow-http", false, "permit plain http for non-loopback hosts")
	fs.DurationVar(&o.Timeout, "timeout", 10*time.Second, "connect/TLS handshake timeout")
	fs.BoolVar(&o.Verbose, "v", false, "debug log to stderr (Authorization redacted)")
	return fs
}

// parseTarget parses flags allowing the positional target anywhere:
// `mcpurl @p -v` and `mcpurl -v @p` both work with stdlib flag.
func parseTarget(fs *flag.FlagSet, args []string) (string, error) {
	pos, err := parseArgs(fs, args, 1)
	if err != nil || len(pos) == 0 {
		return "", err
	}
	return pos[0], nil
}

// parseArgs is parseTarget for up to limit positionals.
func parseArgs(fs *flag.FlagSet, args []string, limit int) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return pos, nil
		}
		if len(pos) == limit {
			return nil, fmt.Errorf("unexpected argument %q", fs.Arg(0))
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

// setup is the common command prologue: flags, target, app construction.
func setup(name string, args []string) (*app.App, error) {
	var o app.Options
	fs := newFlagSet(name, &o)
	target, err := parseTarget(fs, args)
	if err != nil {
		return nil, err
	}
	if target == "" {
		return nil, fmt.Errorf("usage: %s [flags] <url | @profile>", name)
	}
	return open(o, target)
}

// open builds the app for a command that talks to target.
func open(o app.Options, target string) (*app.App, error) {
	o.Target, o.Version = target, version
	a, err := app.New(o, os.Stderr)
	if err != nil {
		return nil, err
	}
	// Every command set up here uses the profile's credential: a missing one
	// is a bad profile (exit 2), caught before any network traffic.
	if err := a.CheckCredentials(); err != nil {
		return nil, err
	}
	return a, nil
}

func cmdBridge(args []string) int {
	a, err := setup(appName, args)
	if err != nil {
		return fail(exitUsage, err)
	}
	ctx, stop := signalCtx()
	defer stop()
	return exitCode(a.Bridge(ctx, os.Stdin, os.Stdout))
}

// defaultCallTimeout bounds call and tools as a whole: they run in scripts,
// where nobody is there to press ^C.
const defaultCallTimeout = 120 * time.Second

// parseCall is setup for call and tools: a target, a tool and up to limit
// positionals in all, of which the last may be missing. It returns those after
// the tool. usage is the synopsis, for -h and for the error.
func parseCall(usage string, args []string, limit int) (a *app.App, r app.ToolRequest, rest []string, err error) {
	var o app.Options
	fs := newFlagSet(appName, &o)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "usage:", usage)
		fs.PrintDefaults()
	}
	fs.BoolVar(&r.JSON, "json", false, "print the server's JSON as it is")
	fs.DurationVar(&r.Timeout, "call-timeout", defaultCallTimeout, "limit for the whole command once the arguments are read, 0 = none")
	pos, err := parseArgs(fs, args, limit)
	switch {
	case err != nil:
		return nil, r, nil, err
	case len(pos) < limit-1 || slices.Contains(pos, ""):
		return nil, r, nil, errors.New("usage: " + usage)
	case r.Timeout < 0:
		return nil, r, nil, errors.New("--call-timeout must not be negative")
	}
	o.HintFlags = hintFlags(fs)
	if len(pos) > 1 {
		r.Tool, rest = pos[1], pos[2:]
	}
	a, err = open(o, pos[0])
	return a, r, rest, err
}

// hintFlags spells the flags that were given for app.Options.HintFlags. Not
// the ones about this run alone — and not --header, whose value may be a
// secret typed in place.
func hintFlags(fs *flag.FlagSet) []string {
	var flags []string
	fs.Visit(func(f *flag.Flag) {
		if slices.Contains([]string{"json", "call-timeout", "timeout", "no-sse", "v", "header"}, f.Name) {
			return
		}
		s := "--" + f.Name
		if b, ok := f.Value.(interface{ IsBoolFlag() bool }); !ok || !b.IsBoolFlag() || f.Value.String() != "true" {
			s += "=" + f.Value.String()
		}
		flags = append(flags, s)
	})
	return flags
}

func cmdCall(args []string) int {
	a, r, rest, err := parseCall("mcpurl call [flags] <url | @profile> <tool> ['<JSON object>' | -]", args, 3)
	if err != nil {
		return fail(exitUsage, err)
	}
	data := []byte("{}")
	if len(rest) > 0 {
		data = []byte(rest[0])
	}
	if string(data) == "-" {
		if data, err = io.ReadAll(os.Stdin); err != nil {
			return fail(exitUsage, fmt.Errorf("reading stdin: %w", err))
		}
	}
	if r.Args, err = app.ParseToolArgs(data); err != nil {
		return fail(exitUsage, err)
	}
	ctx, stop := signalCtx()
	defer stop()
	return exitCode(a.Call(ctx, os.Stdout, r))
}

func cmdTools(args []string) int {
	a, r, _, err := parseCall("mcpurl tools [flags] <url | @profile> [tool]", args, 2)
	if err != nil {
		return fail(exitUsage, err)
	}
	ctx, stop := signalCtx()
	defer stop()
	return exitCode(a.Tools(ctx, os.Stdout, r))
}

// exitCode reports the outcome of a command that talks to the server, so that a
// script can tell "fix the arguments" from "the server is down" from "somebody
// has to log in".
func exitCode(err error) int {
	var te *app.ToolError
	switch {
	case err == nil:
		return exitOK
	case errors.As(err, &te):
		fmt.Fprintln(os.Stderr, te) // the tool speaking, not mcpurl
		return exitTool
	case errors.Is(err, app.ErrUnknownTool):
		return fail(exitUsage, err)
	case app.IsAuthError(err):
		return fail(exitAuth, err)
	}
	return fail(exitTransport, err)
}

func cmdLogin(args []string) int {
	a, err := setup(appName+" login", args)
	if err != nil {
		return fail(exitUsage, err)
	}
	ctx, stop := signalCtx()
	defer stop()
	t, err := a.Login(ctx)
	if errors.Is(err, app.ErrStaticAuth) {
		return fail(exitUsage, err)
	}
	if err != nil {
		return fail(exitAuth, err)
	}
	fmt.Fprintf(os.Stderr, "logged in; access token expires %s\n", t.Expiry.Format(time.RFC3339))
	return exitOK
}

func cmdToken(args []string) int {
	a, err := setup(appName+" token", args)
	if err != nil {
		return fail(exitUsage, err)
	}
	ctx, stop := signalCtx()
	defer stop()
	tok, err := a.AccessToken(ctx)
	if err != nil {
		return fail(exitAuth, err)
	}
	fmt.Fprintln(os.Stdout, tok)
	return exitOK
}

func cmdLogout(args []string) int {
	var o app.Options
	fs := newFlagSet(appName+" logout", &o)
	all := fs.Bool("all", false, "drop tokens for every profile")
	target, err := parseTarget(fs, args)
	if err != nil {
		return fail(exitUsage, err)
	}
	switch {
	case *all:
		a, err := app.New(o, os.Stderr) // no target: config only
		if err != nil {
			return fail(exitUsage, err)
		}
		if err := a.LogoutAll(); err != nil {
			return fail(exitUsage, err)
		}
	case target == "":
		return fail(exitUsage, errors.New("usage: mcpurl logout <url | @profile | --all>"))
	default:
		o.Target = target
		a, err := app.New(o, os.Stderr)
		if err != nil {
			return fail(exitUsage, err)
		}
		if err := a.Logout(); err != nil {
			return fail(exitUsage, err)
		}
	}
	return exitOK
}

func cmdInstall(args []string) int {
	var o app.Options
	fs := newFlagSet(appName+" install", &o)
	client := fs.String("client", "claude-desktop", clientHelp)
	name := fs.String("name", "", "entry/profile name (default: profile name or host)")
	dryRun := fs.Bool("dry-run", false, "print the resulting config without writing")
	target, err := parseTarget(fs, args)
	if err != nil {
		return fail(exitUsage, err)
	}
	if target == "" {
		return fail(exitUsage, errors.New("usage: mcpurl install [flags] <url | @profile>"))
	}
	// open checks the credentials as well: onboarding is where a mistyped
	// secret path or variable is cheapest to catch — not on the MCP client's
	// first start.
	a, err := open(o, target)
	if err != nil {
		return fail(exitUsage, err)
	}
	if err := a.Install(os.Stdout, *client, *name, *dryRun); err != nil {
		return fail(exitUsage, err)
	}
	return exitOK
}

func cmdUninstall(args []string) int {
	fs := flag.NewFlagSet(appName+" uninstall", flag.ContinueOnError)
	client := fs.String("client", "claude-desktop", clientHelp)
	name, err := parseTarget(fs, args)
	if err != nil || name == "" {
		return fail(exitUsage, errors.New("usage: mcpurl uninstall <name | @profile> [--client ...]"))
	}
	a, err := app.New(app.Options{}, os.Stderr)
	if err != nil {
		return fail(exitUsage, err)
	}
	if err := a.Uninstall(*client, name); err != nil {
		return fail(exitUsage, err)
	}
	return exitOK
}

func cmdRules(args []string) int {
	if len(args) != 1 {
		return fail(exitUsage, errors.New("usage: mcpurl rules print | install | uninstall"))
	}
	a, err := app.New(app.Options{}, os.Stderr)
	if err != nil {
		return fail(exitUsage, err)
	}
	switch args[0] {
	case "print":
		err = a.PrintRules(os.Stdout)
	case "install":
		err = a.InstallRules()
	case "uninstall":
		err = a.UninstallRules()
	default:
		err = fmt.Errorf("unknown command %q: want mcpurl rules print | install | uninstall", args[0])
	}
	if err != nil {
		return fail(exitUsage, err)
	}
	return exitOK
}

func cmdShow(args []string) int {
	a, err := app.New(app.Options{}, os.Stderr)
	if err != nil {
		return fail(exitUsage, err)
	}
	name := ""
	if len(args) > 0 {
		name = args[0]
	}
	if err := a.Show(os.Stdout, name); err != nil {
		return fail(exitUsage, err)
	}
	return exitOK
}

func cmdClaudeConfig(args []string) int {
	fs := flag.NewFlagSet(appName+" claude-config", flag.ContinueOnError)
	name := fs.String("name", "", "server name in the client config (default: profile name or host)")
	target, err := parseTarget(fs, args)
	if err != nil || target == "" {
		return fail(exitUsage, errors.New("usage: mcpurl claude-config <url | @profile> [--name NAME]"))
	}
	a, err := app.New(app.Options{}, os.Stderr)
	if err != nil {
		return fail(exitUsage, err)
	}
	if err := a.ClaudeConfig(os.Stdout, target, *name); err != nil {
		return fail(exitUsage, err)
	}
	return exitOK
}
