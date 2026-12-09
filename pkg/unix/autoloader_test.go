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
package unix

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/notapipeline/bwv/v2/pkg/bitw"
)

func TestEnvironmentFileFollowsTheCommandField(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	a := NewAutoloader(nil)
	file := filepath.Join(a.envPath, "gitlab.env")

	c := &bitw.DecryptedCipher{Name: "gitlab", Password: "tok-gitlab", Fields: map[string]string{
		"environment": "password",
	}}
	if err := a.environment(c); err != nil {
		t.Fatalf("environment() error = %v", err)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("environment file not written: %v", err)
	}
	if !strings.Contains(string(b), "GITLAB_PASSWORD=tok-gitlab") {
		t.Errorf("environment file = %q, want GITLAB_PASSWORD", b)
	}

	// Once the cipher names its commands, its values stay out of plain files,
	// and the one written before goes.
	c.Fields["command"] = "glab"
	if err := a.environment(c); err != nil {
		t.Fatalf("environment() error = %v", err)
	}
	if _, err := os.Stat(file); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("environment file still present after the cipher gained a command field: %v", err)
	}

	// And with nothing to remove, it is not an error.
	if err := a.environment(c); err != nil {
		t.Errorf("environment() error = %v with no file to remove", err)
	}
}

func TestEnvironmentFileWritesCustomFields(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	a := NewAutoloader(nil)

	c := &bitw.DecryptedCipher{Name: "gitlab", Username: "me", Fields: map[string]string{
		"environment": "username, token, empty, absent",
		"token":       "tok-gitlab",
		"empty":       "",
	}}
	if err := a.environment(c); err != nil {
		t.Fatalf("environment() error = %v", err)
	}
	b, err := os.ReadFile(filepath.Join(a.envPath, "gitlab.env"))
	if err != nil {
		t.Fatalf("environment file not written: %v", err)
	}
	if want := "export GITLAB_USERNAME=me\nexport GITLAB_TOKEN=tok-gitlab\n"; string(b) != want {
		t.Errorf("environment file = %q, want %q", b, want)
	}
}
