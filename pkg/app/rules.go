// rules: a short block in Claude Code's global rules file, saying that call and
// tools exist. --help tells only those who already know. The block sits between
// two markers, and only what is between them is ever rewritten.

package app

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/vmkteam/mcpurl/pkg/atomicfile"
)

const (
	rulesStart = "<!-- mcpurl:start -->"
	rulesEnd   = "<!-- mcpurl:end -->"
)

const rulesText = `## mcpurl — MCP tools from the shell

- ` + "`mcpurl tools @profile`" + ` — the server's instructions and its tools; ` + "`mcpurl tools @profile <tool>`" + ` — one schema. Read them before the first call to a server.
- ` + "`mcpurl call @profile <tool> '<JSON object>'`" + ` — call a tool. The answer goes to stdout; ` + "`-`" + ` instead of the JSON reads it from stdin.

If the server is already connected (tools named ` + "`mcp__<server>__*`" + `), use those tools. Use ` + "`mcpurl call`" + ` in scripts and pipes, to put a large answer into a file, or when the server is not connected.
Do not write your own JSON-RPC client around ` + "`mcpurl`" + `.
Build arguments that contain SQL or quotes with jq: ` + "`jq -n --rawfile q q.sql '{sql:$q}' | mcpurl call @profile <tool> -`" + `.
A call runs with the user's access, writes included. Ask before a call that changes data, as you would for the same tool in the MCP client.
Exit codes: 1 server unreachable or timeout, 2 bad arguments, 3 login required, 4 the tool returned an error (read stderr).
On exit 3 ask the user to run ` + "`mcpurl login @profile`" + `; do not run it yourself, it waits for a browser.
NEVER run ` + "`mcpurl token`" + `: it prints a live credential.
`

// PrintRules writes the block, markers included: pasted into a file of the
// user's choice it is still recognizable as mcpurl's.
func (a *App) PrintRules(w io.Writer) error {
	_, err := io.WriteString(w, a.rulesBlock()+"\n")
	return err
}

// InstallRules writes the block into the rules file, or brings the one already
// there up to date.
func (a *App) InstallRules() error {
	d, err := readRules()
	if err != nil {
		return err
	}
	switch block := a.rulesBlock(); {
	case d.block == block:
		fmt.Fprintf(a.msg, "mcpurl rules are up to date in %s\n", d.path)
		return nil
	case d.block != "":
		return a.writeRules(d.path, d.before+block+d.after, "updated mcpurl rules in")
	case !d.exists:
		if _, err := os.Lstat(d.path); err == nil {
			return fmt.Errorf("%s is a symlink to a file that does not exist", d.path)
		}
		return a.writeRules(d.path, block+"\n", "created with mcpurl rules:")
	default:
		// One line break before the block and one after, whatever the file
		// ends in: that is what UninstallRules takes back.
		return a.writeRules(d.path, d.before+"\n"+block+"\n", "added mcpurl rules to")
	}
}

// UninstallRules takes the block out, leaving the file as it was without it.
func (a *App) UninstallRules() error {
	d, err := readRules()
	if err != nil {
		return err
	}
	if d.block == "" {
		fmt.Fprintf(a.msg, "no mcpurl rules in %s\n", d.path)
		return nil
	}
	// The two line breaks InstallRules added go with the block — unless the
	// user has since written around it and they hold two lines apart.
	before, after := d.before, d.after
	if before == "" || strings.HasSuffix(before, "\n") {
		after = strings.TrimPrefix(strings.TrimPrefix(after, "\r"), "\n")
		if cut := cutLineBreak(before); after == "" || cut == "" || strings.HasSuffix(cut, "\n") {
			before = cut
		}
	}
	const done = "removed mcpurl rules from"
	if d.before == "" && after == "" && isRegular(d.path) {
		// Nothing but the block, from the first byte: InstallRules created it.
		if err := os.Remove(d.path); err != nil {
			return err
		}
		fmt.Fprintf(a.msg, "%s %s\n", done, d.path)
		return nil
	}
	return a.writeRules(d.path, before+after, done)
}

// refreshRules keeps the profile list current where the block already is:
// adding it is the user's decision. Only warns — the profile change it follows
// has already succeeded.
func (a *App) refreshRules() {
	d, err := readRules()
	if errors.Is(err, errNoClaude) {
		return
	}
	if block := a.rulesBlock(); err == nil && d.block != "" && d.block != block {
		err = a.writeRules(d.path, d.before+block+d.after, "updated mcpurl rules in")
	}
	if err != nil {
		a.warnf("mcpurl rules not updated: %v", err)
	}
}

// writeRules replaces the file and says what was done.
func (a *App) writeRules(path, content, done string) error {
	if err := atomicfile.Write(path, []byte(content), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(a.msg, "%s %s\n", done, path)
	return nil
}

// errNoClaude means Claude Code is not installed; mcpurl does not create its
// directory.
var errNoClaude = errors.New("no Claude Code here")

// rulesDoc is Claude Code's global rules file, split around the block. Without
// one block is "" and before is the whole file.
type rulesDoc struct {
	path                 string
	exists               bool
	before, block, after string
}

func readRules() (d rulesDoc, err error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return d, err
	}
	dir := filepath.Join(home, ".claude")
	if fi, serr := os.Stat(dir); serr != nil || !fi.IsDir() {
		return d, fmt.Errorf("%w (%s is not a directory): `mcpurl rules print` prints the block to paste elsewhere", errNoClaude, dir)
	}
	d.path = filepath.Join(dir, "CLAUDE.md")
	data, err := os.ReadFile(d.path)
	if errors.Is(err, os.ErrNotExist) {
		return d, nil
	}
	if err != nil {
		return d, err
	}
	d.exists, d.before = true, string(data)

	starts, ends := strings.Count(d.before, rulesStart), strings.Count(d.before, rulesEnd)
	if starts == 0 && ends == 0 {
		return d, nil
	}
	from, to := strings.Index(d.before, rulesStart), strings.Index(d.before, rulesEnd)+len(rulesEnd)
	if starts != 1 || ends != 1 || to <= from {
		// Whatever is between the wrong pair would be lost.
		return d, fmt.Errorf("%s: want one %s followed by one %s, found %d and %d: fix the file by hand",
			d.path, rulesStart, rulesEnd, starts, ends)
	}
	d.before, d.block, d.after = d.before[:from], d.before[from:to], d.before[to:]
	return d, nil
}

// rulesBlock renders the block for the current profiles: names only, since the
// URLs would go into every session of the agent, and sorted, so that it does
// not change between runs.
func (a *App) rulesBlock() string {
	text := rulesText
	if names := a.cfg.Names(); len(names) > 0 {
		text += "\nProfiles: @" + strings.Join(names, ", @") + "\n"
	}
	return rulesStart + "\n" + text + rulesEnd
}

// cutLineBreak removes one line break from the end of s.
func cutLineBreak(s string) string {
	if out, ok := strings.CutSuffix(s, "\r\n"); ok {
		return out
	}
	return strings.TrimSuffix(s, "\n")
}

func isRegular(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode().IsRegular()
}
