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
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestLinkInItsOwnDirRemovesEverythingElse(t *testing.T) {
	self, dir := ownedFixture(t)
	r, err := Link(dir, self, []string{"glab", "tsh"})
	if err != nil {
		t.Fatalf("Link() error = %v", err)
	}
	if got, want := entries(t, dir), []string{"glab", "tsh"}; !slices.Equal(got, want) {
		t.Errorf("directory holds %q, want %q", got, want)
	}
	for _, c := range []struct {
		what      string
		got, want []string
	}{
		{"created", r.Created, []string{"tsh"}},
		{"kept", r.Kept, []string{"glab"}},
		{"removed", r.Removed, []string{"elsewhere", "mine", "sub"}},
		{"skipped", r.Skipped, nil},
	} {
		if !slices.Equal(c.got, c.want) {
			t.Errorf("%s %q, want %q", c.what, c.got, c.want)
		}
	}
}

func TestLinkInItsOwnDirReplacesAFileInTheWay(t *testing.T) {
	self, dir := ownedFixture(t)
	r, err := Link(dir, self, []string{"mine"})
	if err != nil {
		t.Fatalf("Link() error = %v", err)
	}
	if target, err := os.Readlink(filepath.Join(dir, "mine")); err != nil || target != self {
		t.Errorf("mine links to %q, %v; want %q", target, err, self)
	}
	if !slices.Equal(r.Created, []string{"mine"}) || !slices.Contains(r.Removed, "mine") {
		t.Errorf("result %+v, want mine removed and created", r)
	}
}

// A directory given with --dir may be shared, as ~/bin is: only bwv's own
// link directory is cleared of files that are not bwv's.
func TestLinkElsewhereNeverTouchesForeignFiles(t *testing.T) {
	self, dir := ownedFixture(t)
	shared := filepath.Join(filepath.Dir(dir), "shared")
	if err := os.Rename(dir, shared); err != nil {
		t.Fatal(err)
	}
	r, err := Link(shared, self, []string{"glab", "mine"})
	if err != nil {
		t.Fatalf("Link() error = %v", err)
	}
	if got, want := entries(t, shared), []string{"elsewhere", "glab", "mine", "sub"}; !slices.Equal(got, want) {
		t.Errorf("directory holds %q, want %q", got, want)
	}
	if !slices.Equal(r.Skipped, []string{"mine"}) || len(r.Removed) != 0 {
		t.Errorf("result %+v, want mine skipped and nothing removed", r)
	}
}

func TestLinkRefusesItsOwnDirWhenItIsALink(t *testing.T) {
	self, dir := ownedFixture(t)
	real := dir + ".real"
	if err := os.Rename(dir, real); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, dir); err != nil {
		t.Fatal(err)
	}
	if _, err := Link(dir, self, []string{"glab"}); err == nil {
		t.Error("Link() through a linked directory succeeded, want an error")
	}
	if got, want := entries(t, real), []string{"elsewhere", "glab", "mine", "sub"}; !slices.Equal(got, want) {
		t.Errorf("directory holds %q, want it untouched %q", got, want)
	}
}

func TestLinkRefusesItsOwnDirWhenItIsNotADirectory(t *testing.T) {
	self, dir := ownedFixture(t)
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Link(dir, self, []string{"glab"}); err == nil {
		t.Error("Link() over a file succeeded, want an error")
	}
	if b, err := os.ReadFile(dir); err != nil || string(b) != "x" {
		t.Errorf("the file in the directory's place was touched: %q, %v", b, err)
	}
}

// A data directory whose bwv resolves somewhere else, such as $HOME, must not
// have that directory's bin cleared.
func TestLinkRefusesItsOwnDirWhenItResolvesElsewhere(t *testing.T) {
	self, dir := ownedFixture(t)
	data := filepath.Dir(filepath.Dir(dir))
	home := filepath.Join(filepath.Dir(data), "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(dir, filepath.Join(home, "bin")); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(data, "bwv")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(home, filepath.Join(data, "bwv")); err != nil {
		t.Fatal(err)
	}
	if _, err := Link(dir, self, []string{"glab"}); err == nil {
		t.Error("Link() into a directory resolving elsewhere succeeded, want an error")
	}
	if got, want := entries(t, filepath.Join(home, "bin")), []string{"elsewhere", "glab", "mine", "sub"}; !slices.Equal(got, want) {
		t.Errorf("directory holds %q, want it untouched %q", got, want)
	}
}

func TestLinkCreatesItsOwnDir(t *testing.T) {
	self, dir := ownedFixture(t)
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := Link(dir, self, []string{"glab"}); err != nil {
		t.Fatalf("Link() error = %v", err)
	}
	if got := entries(t, dir); !slices.Equal(got, []string{"glab"}) {
		t.Errorf("directory holds %q, want glab", got)
	}
}
