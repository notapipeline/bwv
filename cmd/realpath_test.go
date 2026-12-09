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
)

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
