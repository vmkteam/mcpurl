# mcpurl

[![CI](https://github.com/vmkteam/mcpurl/actions/workflows/ci.yml/badge.svg)](https://github.com/vmkteam/mcpurl/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/vmkteam/mcpurl.svg)](https://pkg.go.dev/github.com/vmkteam/mcpurl)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A single-binary bridge between **stdio MCP clients** (Claude Desktop, Cursor,
Windsurf, Claude Code) and **remote MCP servers over Streamable HTTP**, with
OAuth 2.1 handled locally: browser PKCE for people, the `client_credentials`
grant for service accounts on headless machines. Zero runtime dependencies —
no Node, no npx.

```
Claude Desktop ── stdio ── mcpurl ── HTTPS ── https://mcp.example.com/mcp
                             │
                             └─ browser PKCE / client_credentials ── Keycloak / authentik / any OAuth 2.1 AS
```

## Why

Claude Desktop's built-in remote connectors reach MCP servers **from
Anthropic's backend** — servers on private/corporate networks are unreachable.
A local stdio bridge is the only path in, and the incumbent (`mcp-remote`)
requires Node, stores tokens in plaintext and has a history of refresh-token
races. mcpurl is a clean-room Go replacement:

- **Single static binary** (darwin/linux/windows), MIT; macOS builds are
  signed and notarized.
- **Tokens are encrypted at rest** (AES-256-GCM) with the key in the OS
  keychain — never plaintext in config files.
- **Refresh-rotation safe**: atomic writes + cross-process file lock; Keycloak
  "Revoke Refresh Token" mode is the design assumption, not an edge case.
  "Both tokens expired" ends in exactly one browser login — never a loop.
- **IdP-agnostic**: full RFC 9728 / RFC 8414 / OIDC discovery with
  issuer & resource validation and a PKCE downgrade guard. Keycloak today,
  authentik tomorrow — same binary, different profile.
- **Protocol-version-agnostic passthrough**: JSON-RPC flows through untouched;
  the bridge follows the MCP 2025-06-18 Streamable HTTP transport (SSE
  streams, session re-init on 404, `Last-Event-ID` resume, graceful drain).

## Install

```bash
brew install --cask vmkteam/tap/mcpurl
# or:
go install github.com/vmkteam/mcpurl/cmd/mcpurl@latest
# or from a checkout:
make install
```

## Quick start

One command — it persists a profile and writes the Claude Desktop config
entry (with a `.bak` backup, other servers untouched):

```bash
mcpurl install https://mcp.example.com/mcp --name mysrv
# restart Claude Desktop; the browser opens for login on first use
```

No `--client-id` needed when the server offers dynamic client registration
(RFC 7591): mcpurl registers itself on first use. Servers without it —
Keycloak and authentik as usually configured — need a public client
provisioned in the IdP: add `--client-id mcp-cli`.

Prefer to log in ahead of time:

```bash
mcpurl login @mysrv     # browser → IdP → tokens in the keychain
mcpurl token @mysrv     # print a live access token (auto-refresh) for curl
```

Undo: `mcpurl uninstall mysrv` (or `@mysrv`) — it removes the client entry, the
profile it references and the stored tokens. Re-running `install` on an
existing name updates the profile in place.

> **Claude Code doesn't need a bridge** — it connects directly:
> `claude mcp add --transport http mysrv https://mcp.example.com/mcp`.
> That holds while the token can come from a browser login; a service account
> on a headless box needs the bridge — see
> [Headless / service accounts](#headless--service-accounts).

## Commands

```
mcpurl [flags] <url | @profile>          run the stdio bridge (default command)
mcpurl login  <url | @profile>           interactive browser PKCE login
                                         (service account: mint a token)
mcpurl logout <url | @profile | --all>   drop stored tokens and client registration
mcpurl token  <url | @profile>           print access_token (refreshed or re-minted)
mcpurl tools  <url | @profile> [tool]    the server's instructions and tools,
                                         or one tool with its schema
mcpurl call   <url | @profile> <tool> ['<JSON object>' | -]
                                         call one tool, answer to stdout
mcpurl rules  print | install | uninstall
                                         tell Claude Code about call and tools
mcpurl show   [name]                     list profiles / show one (no secrets)
mcpurl claude-config <url | @profile>    print ready-to-paste client config
mcpurl install   <url | @profile> [--client claude-desktop|cursor|windsurf]
                                         write the entry into the client config
mcpurl uninstall <name | @profile> [--client ...]
                                         remove the entry, its profile, tokens
mcpurl version
```

The bare-URL form works with zero config against any spec-compliant server —
discovery does the rest. A profile only pins what discovery can't provide
(client_id where the server has no dynamic registration, a non-default
callback port, scope overrides). The `@` is a
readability marker, not a requirement: `@mysrv` and `mysrv` are the same
target in every command. The exception is a profile named like a command:
`mcpurl @call` starts its bridge, `mcpurl call` is the command.

## Tools from the shell

`mcpurl call` makes one tool call and exits, `mcpurl tools` shows what there
is to call. They are for scripts, pipes and agents with a shell; an MCP client
that has the server connected does not need them.

```bash
mcpurl tools @mysrv              # the server's instructions and its tools
mcpurl tools @mysrv db_query     # one tool: description and argument schema

mcpurl call @mysrv help
mcpurl call @mysrv db_query '{"target":"main","queries":[{"sql":"select 1"}]}' | jq '.results[0]'
jq -n --rawfile q report.sql '{target:"main",queries:[{sql:$q}]}' | mcpurl call @mysrv db_query -
```

- **Arguments** are one JSON object, numbers sent as they are written (no
  int64 id turns into a float); `-` reads it from stdin, none at all means
  `{}`.
- **stdout is the answer** and nothing else: the text of the result, or its
  `structuredContent` when there is no text. Images and other blocks are
  skipped with a line on stderr; `--json` prints the whole result as the server
  sent it.
- **An error is an exit code**, not output that looks like data: 4 when the
  tool answered with an error (its text is on stderr), 1 when the server is
  unreachable or silent, 3 when somebody has to log in.
- **No browser is ever opened.** A stored token is refreshed and a service
  account mints one, but where only a login is left the command fails at once
  and names it: `mcpurl login @mysrv`.
- `--call-timeout` (`120s`, `0` = none) limits the whole command once the
  arguments are read.
- A server without auth needs `--no-oauth`.

A call runs with your access, writes included. To let Claude Code call one
tool without asking, allow that tool: `Bash(mcpurl call @mysrv db_query *)`.
`Bash(mcpurl call *)` allows every tool of every profile. Such rules match the
text of the command, and flags may come before the target
(`mcpurl call -v @mysrv …`), so a *deny* rule of this kind protects nothing:
access control belongs to the server.

An agent does not know the commands exist until something tells it.
`mcpurl rules install` adds a short block to `~/.claude/CLAUDE.md`, the global
rules of Claude Code: when to use them, what the exit codes mean, the names of
your profiles. Only the text between its two markers is ever touched,
`mcpurl install` and `uninstall` keep the profile list in it current, and
`mcpurl rules uninstall` takes it out again. For any other agent paste the
output of `mcpurl rules print`.

## Profiles

`~/.config/mcpurl/config.toml` (`MCPURL_CONFIG` overrides the path). No
secrets live here — tokens are in the keychain/token store:

```toml
[profiles.mysrv]
url          = "https://mcp.example.com/mcp"
clientID     = "mcp-cli"                              # omit to register dynamically (RFC 7591)
callbackPort = 18075
scopes       = ["openid", "profile", "offline_access"]
# issuer     = "https://auth.example.com/realms/main"  # optional: skip discovery

  [profiles.mysrv.headers]
  # "X-Team" = "$MY_TEAM"                              # $VAR expanded from env
```

Resolution order for every setting: **flag > profile > discovery > default**.

## Headless / service accounts

On a machine with no browser and no human — a Linux server running Claude
Code, a CI runner — mcpurl authenticates as a **service account** with the
OAuth `client_credentials` grant (RFC 6749 §4.4). It mints a short-lived
access token, stores it like any other, and mints the next one before it
expires; the MCP client never notices. Nothing ever opens a browser.

```toml
[profiles.mysrv-bot]
url          = "https://mcp.example.com/mcp"
clientID     = "mcp-cli"
issuer       = "https://auth.example.com/application/o/mysrv/"  # required for service accounts
grant        = "client_credentials"
username     = "mcp-bot"                       # authentik service account
passwordFile = "/etc/mcpurl/mcp-bot.secret"    # its app password; or passwordEnv = "MCP_BOT_PASSWORD"
# Keycloak-style client secret instead of username + password:
# clientSecretFile = "/etc/mcpurl/client.secret"   # or clientSecretEnv
```

The profile names where the secret lives, never the secret. A file is
re-read at every mint, so rotating it needs no restart; keep it `0600`
(mcpurl warns otherwise) and give its absolute path.

`issuer` is required here: the secret goes to the IdP the profile names, not
to whichever authorization server the MCP server's metadata points at — a
compromised MCP server must not be able to collect the service account's
password. mcpurl still reads that metadata for its scopes, and refuses to
run if it names a different authorization server. Then:

```bash
mcpurl login @mysrv-bot     # mints a token and prints whom it was issued to
claude mcp add -s user mysrv-bot -- mcpurl @mysrv-bot
```

Two credential shapes are supported:

- **authentik**: the service account's username and an **app password**
  token, the client stays public. The provider's grant types must include
  `client_credentials`, and the account must be bound to the application
  (and to whatever entitlement carries its role). authentik answers the same
  `invalid_grant` to a missing grant type, a missing binding and a wrong
  password — mcpurl's error lists all three.
- **Standard** (Keycloak and most IdPs): a confidential client with service
  accounts enabled; set `clientSecretFile` / `clientSecretEnv` and no
  `username`. In Keycloak leave "Use refresh tokens for client credentials
  grant" off (the default; the switch is deprecated): with it on, every
  token mcpurl mints with `offline_access` would leave an offline session
  behind.

Scopes and the `resource` parameter go as for a browser login: if your IdP
attaches the audience or the role to a scope (e.g. `offline_access`), request
it. Without a secret service (no D-Bus on a server) tokens land in plain
`0600` files under `~/.config/mcpurl/tokens/`.

## Flags

| Flag | Default | Meaning |
|------|---------|---------|
| `--client-id ID` | dynamic registration | OAuth client_id (overrides profile); omit when the server offers RFC 7591 |
| `--scopes "a,b"` | discovery | OAuth scopes override |
| `--callback-port N` | `18075` | Loopback port for `http://127.0.0.1:N/callback`; register it in the IdP for a static client_id |
| `--issuer URL` | — | Skip RFC 9728 discovery, use this authorization server |
| `--header K:V` | — | Extra HTTP header, repeatable; `$VAR` expanded. Sent to the server's origin only, never across a redirect elsewhere |
| `--bearer-env NAME` | — | Static bearer from env (`MY_<NAME>` checked first); disables OAuth |
| `--grant client_credentials` | browser login | Service account, no browser (see above) |
| `--username NAME` | — | Service account name (authentik shape) |
| `--password-file PATH` / `--password-env NAME` | — | Where the service account's app password lives |
| `--client-secret-file PATH` / `--client-secret-env NAME` | — | Where the client secret lives (standard shape, no `--username`) |
| `--no-oauth` | false | Never attempt OAuth (401 is fatal) |
| `--no-keychain` | false | Force the file token store |
| `--no-sse` | false | Don't open the GET listening stream |
| `--allow-http` | false | Permit plain http for non-loopback hosts |
| `--timeout 10s` | `10s` | Connect/TLS timeout (no overall response timeout — tools can be slow) |
| `--call-timeout 120s` | `120s` | `call`, `tools`: limit for the whole command once the arguments are read, `0` = none |
| `--json` | false | `call`, `tools`: print the server's JSON as it is |
| `-v` | false | Debug log to stderr: statuses, challenges and failed-response bodies; never request headers or token material |

## How auth works

When it needs a token, mcpurl discovers the authorization server (RFC 9728
`WWW-Authenticate` of the server's `401` → well-known fallback → RFC 8414 /
OIDC metadata), validates the issuer and resource identifiers, refuses
PKCE-less servers, and runs the
Authorization Code + PKCE (S256) flow through your browser with the RFC 8707
`resource` parameter. Without a configured client_id it registers itself
first (RFC 7591 dynamic client registration, when the server advertises a
`registration_endpoint`): a public client bound to the loopback callback,
kept in `~/.config/mcpurl/clients/` and reused — re-registered automatically
when the server rejects it on token refresh. Tokens are stored encrypted (AES-256-GCM) under
`~/.config/mcpurl/tokens/`, keyed by endpoint + client_id, with the
encryption key in the macOS keychain / Secret Service; `--no-keychain` (and
Windows in v1) falls back to plain `0600` files.

Refresh is proactive (60 s before expiry) and single-flight across
processes: several bridge instances coordinate via a file lock, always
persisting rotated refresh tokens. If refresh is rejected, mcpurl falls back
to one interactive login — the pending MCP request just waits. A refresh
token goes back only to the authorization server that issued it: if the MCP
server's metadata starts naming another one, mcpurl logs in there instead of
handing it the token.

A static client (`clientID`) must be **public** with PKCE S256 and have
`http://127.0.0.1:<callbackPort>/callback` registered as a redirect URI in
the IdP; dynamic registration sets up both by itself.

A service account never sees a browser: with `grant = "client_credentials"`
mcpurl mints the access token at the token endpoint of the pinned `issuer`,
stores it the same way and mints the next one before it expires — see
[Headless / service accounts](#headless--service-accounts). Token-endpoint
requests never follow redirects: on 307/308 the form — a password, a refresh
token, an authorization code — would be re-sent to wherever `Location`
points. Other requests follow a redirect only within the same origin (scheme,
host, port) and only when it keeps the method, so a 307 from `/mcp` to `/mcp/`
works, and the token, the session id and tool arguments never leave the
server. Metadata documents may redirect to another host, but only over https.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | stdin EOF / clean shutdown; `call`, `tools`: the answer is on stdout |
| 1 | fatal transport error: the MCP or the authorization server is unreachable; `call`, `tools`: also no answer in time |
| 2 | usage / bad profile, unknown tool name in `tools` |
| 3 | auth failed; `call`, `tools`: login required |
| 4 | `call`: the tool answered with an error |

## Troubleshooting

- stdout is exclusively the MCP channel; everything human-readable goes to
  stderr. Claude Desktop keeps it in `~/Library/Logs/Claude/mcp-server-*.log`.
- Add `"-v"` to the client's `args` for a full trace (tokens are redacted).
- `login` fails with "port busy or not registered"? Check the redirect URI in
  the IdP and that nothing else listens on the callback port.
- The browser login page reports an unknown or invalid client? The server has
  forgotten mcpurl's dynamic registration: `mcpurl logout @mysrv` drops it,
  and the next start registers anew.
- A service account gets `invalid_grant`? authentik gives that same answer
  for a provider without the `client_credentials` grant type, an account not
  bound to the application, and a wrong or expired app password — the error
  lists all three. The refusal is remembered for 30 s (or until the secret
  changes), so fix the IdP side and wait, or rotate the secret.
- `protected resource metadata not found for …`? The lines below it say what
  each attempt got. `probe POST → 403, no WWW-Authenticate`: something in
  front of the server refuses it — a gate that wants a header goes in the
  profile `headers`, which discovery sends to the server's own origin too.
  `200 text/html, not a metadata document`: the host's web app answers that
  well-known path, so the server must name its metadata in the 401's
  `resource_metadata` — or pin `issuer` in the profile.
- `HTTP 307 redirect to … not followed`? The server answers from another URL
  than the configured one: put the URL from the message in the profile. When it
  says `it is plain http`, the server does not know it is behind a TLS proxy —
  the `https` URL in the message avoids the redirect.
- `… names authorization server X, but the profile pins issuer Y`? The
  server's metadata points at another IdP than the profile's `issuer`: fix
  whichever is wrong — the service account's secret goes to the configured
  issuer only.
- Manual end-to-end check: `npx @modelcontextprotocol/inspector` with command
  `mcpurl`, args `@mysrv`.

## Development

```bash
make test     # go test -race ./...
make lint     # golangci-lint (config verified in CI)
make build    # ./mcpurl with the version stamped from git
make dist     # darwin arm64/amd64, linux amd64, windows amd64
```

Layout: `cmd/mcpurl` (CLI shell) → `pkg/app` (profiles, wiring, commands) →
`pkg/mcp` (Streamable HTTP client, SSE parser, stdio bridge) + `pkg/oauth`
(discovery, PKCE login, refresh, token storage). `pkg/mcp` and `pkg/oauth`
are independent; the bridge sees auth only as a `TokenProvider` interface.

## License

[MIT](LICENSE)
