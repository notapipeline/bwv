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
package links

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/notapipeline/bwv/v2/pkg/types"
)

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
	r, err := Link(dir, self, []string{"glab", "glab@work", "mine", "../escape"})
	if err != nil {
		t.Fatalf("Link() error = %v", err)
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
	if _, err := Link(dir, self, []string{"glab", "glab@work", "mine", "../escape"}); err != nil {
		t.Fatalf("Link() error = %v", err)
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

func TestLinkHandlersMakesTheOpeners(t *testing.T) {
	_, self, dir, _, stale := linkFixture(t)
	r, err := Handlers(dir, self)
	if err != nil {
		t.Fatalf("Handlers() error = %v", err)
	}
	if want := []string{"www-browser", "x-www-browser", "xdg-open"}; !slices.Equal(r.Created, want) {
		t.Errorf("created %q, want %q", r.Created, want)
	}
	if _, err := os.Lstat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a stale link to bwv in the handler directory was kept: %v", err)
	}
}

func TestCommandsLeaveOutWhatNamesNoCommand(t *testing.T) {
	got := Commands([]types.Grant{
		{Command: "glab", Variable: "GITLAB_TOKEN", Item: "gitlab.com", Source: "token"},
		{Command: "tsh", Item: "sign-in", Source: "oidc", OIDC: true},
		{Command: "../x", Item: "sign-in", Source: "oidc", OIDC: true, Problem: "not a valid command name"},
		{Rule: "dex.*=corp-github", Item: "dex", Source: "oidc-connector"},
	})
	if want := []string{"glab", "tsh"}; !slices.Equal(got, want) {
		t.Errorf("Commands() = %q, want %q", got, want)
	}
}
