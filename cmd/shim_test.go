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
	"os"
	"path/filepath"
	"testing"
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

func TestShimKind(t *testing.T) {
	for name, want := range map[string]shimKind{
		"glab":          commandShim,
		"tsh@work":      commandShim,
		"xdg-open":      openerShim,
		"x-www-browser": openerShim,
		"www-browser":   openerShim,
		"bwv-oidc-host": hostShim,
	} {
		if got := kindOf(name); got != want {
			t.Errorf("kindOf(%q) = %v, want %v", name, got, want)
		}
	}
}
