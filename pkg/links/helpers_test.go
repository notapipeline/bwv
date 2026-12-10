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
	"fmt"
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

// ownedFixture is a bwv binary and bwv's own link directory under a data
// directory of its own, holding a link to bwv for glab, a foreign file, a link
// to something else and a subdirectory.
func ownedFixture(t *testing.T) (self, dir string) {
	t.Helper()
	root := t.TempDir()
	t.Setenv("XDG_DATA_HOME", filepath.Join(root, "data"))
	self = executable(t, filepath.Join(root, "usr", "bin"), "bwv")
	dir, err := DefaultDir()
	if err != nil {
		t.Fatal(err)
	}
	executable(t, dir, "mine")
	other := executable(t, filepath.Join(root, "usr", "bin"), "other")
	for name, target := range map[string]string{"glab": self, "elsewhere": other} {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	executable(t, filepath.Join(dir, "sub"), "inside")
	return self, dir
}

// entries lists the names in dir.
func entries(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range es {
		names = append(names, e.Name())
	}
	return names
}

func fmtLine(format string, args ...any) string { return fmt.Sprintf(format, args...) }
