/*
 *   Copyright 2026 Martin Proffitt <mproffitt@choclab.net>
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package cmd

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/godbus/dbus/v5"
	"github.com/notapipeline/bwv/v2/pkg/bwv"
	"github.com/notapipeline/bwv/v2/pkg/session"
	"github.com/notapipeline/bwv/v2/pkg/types"
)

// executable writes an executable file at dir/name and returns its path.
func executable(t *testing.T, dir, name string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestShimName(t *testing.T) {
	for _, tt := range []struct {
		argv0, self, want string
		shim              bool
	}{
		{"bwv", "/usr/bin/bwv", "", false},
		{"/usr/bin/bwv", "/usr/bin/bwv", "", false},
		{"./bwv", "/home/me/src/bwv/bwv", "", false},
		{"bwv", "/usr/local/bin/bwv-2.1", "", false},
		{"glab", "/usr/bin/bwv", "glab", true},
		{"/home/me/.local/share/bwv/bin/glab@work", "/usr/bin/bwv", "glab@work", true},
	} {
		name, shim := shimName(tt.argv0, tt.self)
		if name != tt.want || shim != tt.shim {
			t.Errorf("shimName(%q, %q) = %q, %v; want %q, %v", tt.argv0, tt.self, name, shim, tt.want, tt.shim)
		}
	}
}

func TestRealCommandSkipsBwvItself(t *testing.T) {
	var (
		root  = t.TempDir()
		bin   = filepath.Join(root, "usr", "bin")
		shims = filepath.Join(root, "shims")
		self  = executable(t, bin, "bwv")
		real  = executable(t, bin, "glab")
	)
	if err := os.MkdirAll(shims, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(self, filepath.Join(shims, "glab")); err != nil {
		t.Fatal(err)
	}
	// Not executable: never a candidate.
	if err := os.WriteFile(filepath.Join(root, "glab"), nil, 0o644); err != nil {
		t.Fatal(err)
	}

	path := strings.Join([]string{root, shims, "", bin}, string(os.PathListSeparator))
	got, err := realCommand("glab", self, path)
	if err != nil {
		t.Fatalf("realCommand() error = %v", err)
	}
	if got != real {
		t.Errorf("realCommand() = %q, want %q", got, real)
	}

	if _, err := realCommand("kubectl", self, path); !errors.Is(err, errNoCommand) {
		t.Errorf("realCommand(kubectl) error = %v, want errNoCommand", err)
	}
	// With only the shim on PATH, it must not run bwv as glab again.
	if _, err := realCommand("glab", self, shims); !errors.Is(err, errNoCommand) {
		t.Errorf("realCommand() with only the shim on PATH error = %v, want errNoCommand", err)
	}
}

func TestWithEnv(t *testing.T) {
	got := withEnv([]string{"HOME=/home/me", "GITLAB_TOKEN=stale", "PATH=/usr/bin"},
		map[string]string{"GITLAB_TOKEN": "fresh", "GITLAB_HOST": "gitlab.com"})
	want := []string{"HOME=/home/me", "GITLAB_TOKEN=fresh", "PATH=/usr/bin", "GITLAB_HOST=gitlab.com"}
	if !slices.Equal(got, want) {
		t.Errorf("withEnv() = %q, want %q", got, want)
	}
}

// linkFixture is a bwv binary and a link directory holding a file of its own
// and a stale link to bwv.
func linkFixture(t *testing.T) (root, self, dir, other, stale string) {
	t.Helper()
	root = t.TempDir()
	self = executable(t, filepath.Join(root, "usr", "bin"), "bwv")
	dir = filepath.Join(root, "shims")
	other = executable(t, dir, "mine")
	stale = filepath.Join(dir, "stale")
	if err := os.Symlink(self, stale); err != nil {
		t.Fatal(err)
	}
	return root, self, dir, other, stale
}

func TestLinkReportsWhatItDid(t *testing.T) {
	_, self, dir, _, _ := linkFixture(t)
	r, err := link(dir, self, []string{"glab", "glab@work", "mine", "../escape"})
	if err != nil {
		t.Fatalf("link() error = %v", err)
	}
	for _, c := range []struct {
		what      string
		got, want []string
	}{
		{"created", r.Created, []string{"glab", "glab@work"}},
		{"removed", r.Removed, []string{"stale"}},
		{"skipped", r.Skipped, []string{"../escape", "mine"}},
	} {
		if !slices.Equal(c.got, c.want) {
			t.Errorf("%s %q, want %q", c.what, c.got, c.want)
		}
	}
}

func TestLinkTouchesOnlyItsOwnLinks(t *testing.T) {
	root, self, dir, other, stale := linkFixture(t)
	if _, err := link(dir, self, []string{"glab", "glab@work", "mine", "../escape"}); err != nil {
		t.Fatalf("link() error = %v", err)
	}
	for _, name := range []string{"glab", "glab@work"} {
		if target, err := os.Readlink(filepath.Join(dir, name)); err != nil || target != self {
			t.Errorf("%s links to %q, %v; want %q", name, target, err, self)
		}
	}
	if _, err := os.Lstat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("stale link not removed: %v", err)
	}
	if b, err := os.ReadFile(other); err != nil || string(b) != "#!/bin/sh\n" {
		t.Errorf("a file that is not a link to bwv was touched: %q, %v", b, err)
	}
	if _, err := os.Lstat(filepath.Join(root, "escape")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a link was made outside the directory: %v", err)
	}
}

func TestLinkTwiceChangesNothing(t *testing.T) {
	_, self, dir, _, _ := linkFixture(t)
	commands := []string{"glab", "glab@work"}
	if _, err := link(dir, self, commands); err != nil {
		t.Fatalf("link() error = %v", err)
	}
	r, err := link(dir, self, commands)
	if err != nil {
		t.Fatalf("link() error = %v", err)
	}
	if len(r.Created)+len(r.Removed) != 0 || !slices.Equal(r.Kept, commands) {
		t.Errorf("second run = %+v, want everything kept", r)
	}
}

// standInEnv routes the commands' client to a stand-in bwv answering Env.
func standInEnv(t *testing.T, env func(string) (map[string]string, *dbus.Error)) {
	t.Helper()
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		t.Skipf("no session bus: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err = conn.ExportMethodTable(map[string]any{"Env": env}, session.ObjectPath, session.Interface); err != nil {
		t.Fatal(err)
	}
	orig := newBwvClient
	t.Cleanup(func() { newBwvClient = orig })
	newBwvClient = func(o bwv.Options) (*bwv.Client, error) {
		o.Destination = conn.Names()[0]
		return bwv.NewClient(o)
	}
}

type execCall struct {
	path       string
	argv, envv []string
}

func stubExec(t *testing.T) *execCall {
	t.Helper()
	var call execCall
	orig := execve
	t.Cleanup(func() { execve = orig })
	execve = func(path string, argv, envv []string) error {
		call = execCall{path, argv, envv}
		return errors.New("stubbed")
	}
	return &call
}

func TestRunAsExecsTheRealCommandWithItsEnvironment(t *testing.T) {
	bin := t.TempDir()
	real := executable(t, bin, "glab")
	t.Setenv("PATH", bin)
	t.Setenv("GITLAB_TOKEN", "stale")
	standInEnv(t, func(command string) (map[string]string, *dbus.Error) {
		if command != "glab@work" {
			return nil, dbus.NewError(session.ErrNotFound, []any{"not found"})
		}
		return map[string]string{"GITLAB_TOKEN": "tok-work"}, nil
	})
	call := stubExec(t)

	if _, err := runAs("glab@work", []string{"mr", "list"}); err == nil || !strings.Contains(err.Error(), "stubbed") {
		t.Fatalf("runAs() error = %v, want it to reach exec", err)
	}
	if call.path != real {
		t.Errorf("exec path = %q, want %q", call.path, real)
	}
	if want := []string{"glab", "mr", "list"}; !slices.Equal(call.argv, want) {
		t.Errorf("exec argv = %q, want %q", call.argv, want)
	}
	if !slices.Contains(call.envv, "GITLAB_TOKEN=tok-work") || slices.Contains(call.envv, "GITLAB_TOKEN=stale") {
		t.Errorf("exec environment does not carry the vault's GITLAB_TOKEN in place of the inherited one")
	}
}

func TestRunAsNeverRunsWithoutItsEnvironment(t *testing.T) {
	bin := t.TempDir()
	executable(t, bin, "glab")
	t.Setenv("PATH", bin)
	standInEnv(t, func(string) (map[string]string, *dbus.Error) {
		return nil, dbus.NewError(session.ErrFailed, []any{`cipher "first": conflict`})
	})
	call := stubExec(t)

	code, err := runAs("glab", nil)
	if err == nil || code != 1 {
		t.Errorf("runAs() = %d, %v; want 1 and the server's failure", code, err)
	}
	if call.path != "" {
		t.Errorf("exec ran %q although the environment could not be served", call.path)
	}
}

func TestRunAsCommandNotOnPath(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	call := stubExec(t)
	if code, err := runAs("glab", nil); code != exitCommandNotFound || !errors.Is(err, errNoCommand) {
		t.Errorf("runAs() = %d, %v; want %d, errNoCommand", code, err, exitCommandNotFound)
	}
	if call.path != "" {
		t.Errorf("exec ran %q", call.path)
	}
}

func TestRunArgs(t *testing.T) {
	for _, tt := range []struct {
		args    []string
		name    string
		rest    []string
		wantErr bool
	}{
		{[]string{"glab@work", "mr", "list"}, "glab@work", []string{"mr", "list"}, false},
		{[]string{"--", "glab", "--help"}, "glab", []string{"--help"}, false},
		{[]string{"--"}, "", nil, true},
		{nil, "", nil, true},
	} {
		name, rest, err := runArgs(tt.args)
		if (err != nil) != tt.wantErr || name != tt.name || !slices.Equal(rest, tt.rest) {
			t.Errorf("runArgs(%q) = %q, %q, %v", tt.args, name, rest, err)
		}
	}
}

func TestPrintGrants(t *testing.T) {
	var b strings.Builder
	printGrants(&b, []types.Grant{
		{Command: "glab", Variable: "GITLAB_TOKEN", Item: "gitlab.com", ItemID: "id1", Source: "30d"},
		{Command: "tool", Variable: "TOKEN", Item: "first", ItemID: "id2", Source: "token", Problem: "conflict: TOKEN has different values"},
	})
	out := b.String()
	for _, want := range []string{"COMMAND", "VARIABLE", "ITEM", "FIELD", "PROBLEM", "glab", "GITLAB_TOKEN", "gitlab.com", "30d", "conflict: TOKEN"} {
		if !strings.Contains(out, want) {
			t.Errorf("output does not contain %q:\n%s", want, out)
		}
	}
}
