package app

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// rulesHome sets up a home with Claude Code in it and returns the path of its
// rules file, which holds content — or does not exist, for nil.
func rulesHome(t *testing.T, content *string) string {
	t.Helper()
	writeConfig(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	path := filepath.Join(home, ".claude", "CLAUDE.md")
	require.NoError(t, os.Mkdir(filepath.Dir(path), 0o700))
	if content != nil {
		require.NoError(t, os.WriteFile(path, []byte(*content), 0o640))
	}
	return path
}

func rulesApp(t *testing.T, target string) (*App, *strings.Builder) {
	t.Helper()
	var msg strings.Builder
	a, err := New(Options{Target: target}, &msg)
	require.NoError(t, err)
	return a, &msg
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(data)
}

func TestPrintRules(t *testing.T) {
	writeConfig(t)
	a, _ := rulesApp(t, "")
	a.cfg.Profiles["zeta"] = Profile{URL: "https://zeta.example.com/mcp"}
	a.cfg.Profiles["beta"] = Profile{URL: "https://beta.example.com/mcp"}
	var out strings.Builder
	require.NoError(t, a.PrintRules(&out))
	assert.True(t, strings.HasPrefix(out.String(), rulesStart+"\n## mcpurl — MCP tools from the shell\n"), out.String())
	assert.True(t, strings.HasSuffix(out.String(), "\n\nProfiles: @acme, @beta, @zeta\n"+rulesEnd+"\n"), "sorted: %s", out.String())
	assert.NotContains(t, out.String(), "example.com", "names only, no URLs")

	clear(a.cfg.Profiles)
	out.Reset()
	require.NoError(t, a.PrintRules(&out))
	assert.NotContains(t, out.String(), "Profiles:")
}

// install, install again, uninstall: the second changes nothing, the third
// gives back the very file there was, whatever it ended in.
func TestRulesRoundTrip(t *testing.T) {
	for name, content := range map[string]*string{
		"text":            new("# Mine\n\n- a rule\n"),
		"no line break":   new("# Mine"),
		"blank lines":     new("# Mine\n\n\n"),
		"CRLF":            new("# Mine\r\n- a rule\r\n"),
		"another's block": new("<!-- pcurl:start -->\nx\n<!-- pcurl:end -->\n"),
		"empty":           new(""),
		"missing":         nil,
	} {
		t.Run(name, func(t *testing.T) {
			path := rulesHome(t, content)
			a, msg := rulesApp(t, "")

			require.NoError(t, a.InstallRules())
			first := readFile(t, path)
			assert.Contains(t, first, a.rulesBlock())
			if content != nil {
				assert.True(t, strings.HasPrefix(first, *content), "what was there stays, byte for byte")
				fi, err := os.Stat(path)
				require.NoError(t, err)
				assert.Equal(t, os.FileMode(0o640), fi.Mode().Perm())
			}

			require.NoError(t, a.InstallRules())
			assert.Equal(t, first, readFile(t, path))
			assert.Contains(t, msg.String(), "up to date")

			require.NoError(t, a.UninstallRules())
			if content == nil {
				assert.NoFileExists(t, path, "install created it")
			} else {
				assert.Equal(t, *content, readFile(t, path))
			}

			require.NoError(t, a.UninstallRules(), "nothing to remove is fine")
			assert.Contains(t, msg.String(), "no mcpurl rules in "+path)
		})
	}
}

// The user may write around the block and move it; an update and a removal
// touch only what is between the markers, and never join two of their lines.
func TestRulesInTheMiddle(t *testing.T) {
	old := rulesStart + "\nold text\n" + rulesEnd
	for name, tt := range map[string]struct{ before, after, left string }{
		"blank lines around": {"above\n\n", "\n\nbelow\n", "above\n\nbelow\n"},
		"no blank lines":     {"above\n", "\nbelow\n", "above\nbelow\n"},
		"first":              {"", "\n\nbelow", "\nbelow"},
		"inside a line":      {"above ", " x\nbelow\n", "above  x\nbelow\n"},
		"end of a line":      {"above ", "\nbelow\n", "above \nbelow\n"},
		"CRLF":               {"above\r\n\r\n", "\r\nbelow\r\n", "above\r\nbelow\r\n"},
	} {
		t.Run(name, func(t *testing.T) {
			content := tt.before + old + tt.after
			path := rulesHome(t, &content)
			a, msg := rulesApp(t, "")
			require.NoError(t, a.InstallRules())
			assert.Equal(t, tt.before+a.rulesBlock()+tt.after, readFile(t, path))
			assert.Contains(t, msg.String(), "updated mcpurl rules in "+path)
			require.NoError(t, a.UninstallRules())
			assert.Equal(t, tt.left, readFile(t, path))
		})
	}
}

// Without a clear pair of markers there is no telling what is the user's.
func TestRulesBrokenMarkers(t *testing.T) {
	for name, content := range map[string]string{
		"start only":            "a\n" + rulesStart + "\nb\n",
		"end only":              "a\n" + rulesEnd + "\nb\n",
		"wrong order":           rulesEnd + "\nb\n" + rulesStart,
		"wrong order, adjacent": rulesEnd + rulesStart,
		"two blocks":            strings.Repeat(rulesStart+"\nx\n"+rulesEnd+"\n", 2),
		"two starts":            rulesStart + "\n" + rulesStart + "\nx\n" + rulesEnd,
	} {
		t.Run(name, func(t *testing.T) {
			path := rulesHome(t, &content)
			a, msg := rulesApp(t, "")

			require.ErrorContains(t, a.InstallRules(), path)
			require.ErrorContains(t, a.UninstallRules(), path)
			assert.Equal(t, content, readFile(t, path), "untouched")

			a.refreshRules()
			assert.Contains(t, msg.String(), "mcpurl rules not updated: "+path)
			assert.Equal(t, content, readFile(t, path), "untouched")
		})
	}
}

func TestRulesSymlink(t *testing.T) {
	path := rulesHome(t, nil)
	target := filepath.Join(t.TempDir(), "dotfiles.md")
	require.NoError(t, os.Symlink(target, path))
	a, _ := rulesApp(t, "")
	require.ErrorContains(t, a.InstallRules(), "symlink to a file that does not exist")

	require.NoError(t, os.WriteFile(target, []byte("mine\n"), 0o600))
	require.NoError(t, a.InstallRules())
	assert.Contains(t, readFile(t, target), rulesStart)
	require.NoError(t, a.UninstallRules())
	assert.Equal(t, "mine\n", readFile(t, target))
	fi, err := os.Lstat(path)
	require.NoError(t, err)
	assert.NotZero(t, fi.Mode()&os.ModeSymlink, "still a link")
}

func TestRulesNoClaude(t *testing.T) {
	writeConfig(t)
	t.Setenv("HOME", t.TempDir())
	a, msg := rulesApp(t, "")
	require.ErrorContains(t, a.InstallRules(), "mcpurl rules print")
	a.refreshRules()
	assert.Empty(t, msg.String(), "install must not talk about rules nobody asked for")
}

// mcpurl install and uninstall keep the profile list current where the block
// is, and do not add it where it is not.
func TestInstallRefreshesRules(t *testing.T) {
	mine := "mine\n"
	path := rulesHome(t, &mine)
	const url = "https://new.example.com/mcp"

	a, _ := rulesApp(t, url)
	require.NoError(t, a.Install(io.Discard, "claude-desktop", "", false))
	assert.Equal(t, mine, readFile(t, path), "no block, none added")
	a, _ = rulesApp(t, "")
	require.NoError(t, a.Uninstall("claude-desktop", "new"))
	assert.Equal(t, mine, readFile(t, path))

	require.NoError(t, a.InstallRules())
	assert.Contains(t, readFile(t, path), "Profiles: @acme\n")

	a, _ = rulesApp(t, url)
	stale := strings.Replace(readFile(t, path), "@acme", "@gone", 1)
	require.NoError(t, os.WriteFile(path, []byte(stale), 0o600))
	require.NoError(t, a.Install(io.Discard, "claude-desktop", "", true))
	assert.Equal(t, stale, readFile(t, path), "a dry run writes nothing, a stale list included")
	require.NoError(t, a.Install(io.Discard, "claude-desktop", "", false))
	assert.Contains(t, readFile(t, path), "Profiles: @acme, @new\n")

	a, _ = rulesApp(t, "")
	require.NoError(t, a.Uninstall("claude-desktop", "new"))
	assert.Contains(t, readFile(t, path), "Profiles: @acme\n")
	require.NoError(t, a.UninstallRules())
	assert.Equal(t, mine, readFile(t, path))

	// A file that cannot be refreshed is a warning: the install has succeeded.
	require.NoError(t, os.WriteFile(path, []byte(rulesStart), 0o600))
	a, msg := rulesApp(t, url)
	require.NoError(t, a.Install(io.Discard, "claude-desktop", "", false))
	assert.Contains(t, msg.String(), "mcpurl rules not updated")
}
