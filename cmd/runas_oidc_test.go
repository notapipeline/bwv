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
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/godbus/dbus/v5"
	"github.com/notapipeline/bwv/v2/pkg/links"
	"github.com/notapipeline/bwv/v2/pkg/session"
)

func envValue(envv []string, name string) (string, bool) {
	for _, kv := range envv {
		if k, v, _ := strings.Cut(kv, "="); k == name {
			return v, true
		}
	}
	return "", false
}

// oidcFixture puts tsh and glab on PATH, with $XDG_DATA_HOME in a temp dir
// holding the sign-in handler, and returns PATH and the handler directory.
func oidcFixture(t *testing.T) (path, handlers string) {
	t.Helper()
	path, handlers = bareOIDCFixture(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := links.Handlers(handlers, self); err != nil {
		t.Fatal(err)
	}
	return path, handlers
}

// bareOIDCFixture is oidcFixture without the sign-in handler installed.
func bareOIDCFixture(t *testing.T) (path, handlers string) {
	t.Helper()
	data := t.TempDir()
	bin := t.TempDir()
	executable(t, bin, "tsh")
	executable(t, bin, "glab")
	t.Setenv("XDG_DATA_HOME", data)
	t.Setenv("PATH", bin)
	t.Setenv("BWV_OIDC_COMMAND", "")
	return bin, filepath.Join(data, "bwv", "oidc")
}

// captureStderr returns what fn writes to os.Stderr.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stderr
	os.Stderr = w
	defer func() { os.Stderr = orig }()
	out := make(chan string)
	go func() {
		b, err := io.ReadAll(r)
		if err != nil {
			t.Error(err)
		}
		out <- string(b)
	}()
	fn()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return <-out
}

func notFound(command string) (map[string]string, *dbus.Error) {
	return nil, dbus.NewError(session.ErrNotFound, []any{command + " not found"})
}

func TestRunAsAnOIDCCommandWithoutVariables(t *testing.T) {
	path, handlers := oidcFixture(t)
	standIn(t, notFound, []string{"tsh"})
	call := stubExec(t)

	if _, err := runAs("tsh", []string{"login"}); err == nil || !strings.Contains(err.Error(), "stubbed") {
		t.Fatalf("runAs() error = %v, want it to reach exec", err)
	}
	if got, _ := envValue(call.envv, "PATH"); got != handlers+string(os.PathListSeparator)+path {
		t.Errorf("PATH = %q, want the handler directory first", got)
	}
	if got, _ := envValue(call.envv, "BWV_OIDC_COMMAND"); got != "tsh" {
		t.Errorf("BWV_OIDC_COMMAND = %q, want tsh", got)
	}
}

func TestRunAsALabelOfAnOIDCCommand(t *testing.T) {
	_, handlers := oidcFixture(t)
	standIn(t, func(command string) (map[string]string, *dbus.Error) {
		if command != "tsh@work" {
			return notFound(command)
		}
		return map[string]string{"TELEPORT_PROXY": "work.example.com"}, nil
	}, []string{"tsh"})
	call := stubExec(t)

	_, _ = runAs("tsh@work", nil)
	if got, _ := envValue(call.envv, "PATH"); !strings.HasPrefix(got, handlers+string(os.PathListSeparator)) {
		t.Errorf("PATH = %q, want the handler directory first", got)
	}
	if !slices.Contains(call.envv, "TELEPORT_PROXY=work.example.com") || !slices.Contains(call.envv, "BWV_OIDC_COMMAND=tsh") {
		t.Errorf("tsh@work did not get both its variables and the sign-in handler")
	}
}

// Without the sign-in handler installed, an oidc command runs as it would
// without bwv, and says how to install it; bwv writes nothing.
func TestRunAsAnOIDCCommandWithoutTheHandler(t *testing.T) {
	path, handlers := bareOIDCFixture(t)
	for _, tt := range []struct {
		name    string
		prepare func()
	}{
		{"missing", func() {}},
		{"not bwv", func() { executable(t, handlers, "xdg-open") }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.prepare()
			standIn(t, notFound, []string{"tsh"})
			call := stubExec(t)

			stderr := captureStderr(t, func() {
				if _, err := runAs("tsh", []string{"login"}); err == nil || !strings.Contains(err.Error(), "stubbed") {
					t.Errorf("runAs() error = %v, want it to reach exec", err)
				}
			})
			if strings.Count(stderr, "\n") != 1 || !strings.Contains(stderr, "bwv oidc install") {
				t.Errorf("stderr %q, want one warning naming bwv oidc install", stderr)
			}
			if got, _ := envValue(call.envv, "PATH"); got != path {
				t.Errorf("PATH = %q, want %q without the handler directory", got, path)
			}
			if v, ok := envValue(call.envv, "BWV_OIDC_COMMAND"); ok && v != "" {
				t.Errorf("BWV_OIDC_COMMAND = %q without the sign-in handler", v)
			}
			if _, err := os.Lstat(filepath.Join(handlers, "x-www-browser")); !os.IsNotExist(err) {
				t.Errorf("x-www-browser: %v; the shim must not write the handler", err)
			}
		})
	}
}

func TestRunAsLeavesOtherCommandsAlone(t *testing.T) {
	path, _ := oidcFixture(t)
	standIn(t, func(string) (map[string]string, *dbus.Error) {
		return map[string]string{"GITLAB_TOKEN": "tok"}, nil
	}, []string{"tsh"})
	call := stubExec(t)

	_, _ = runAs("glab", nil)
	if got, _ := envValue(call.envv, "PATH"); got != path {
		t.Errorf("PATH = %q, want %q unchanged", got, path)
	}
	if v, ok := envValue(call.envv, "BWV_OIDC_COMMAND"); ok && v != "" {
		t.Errorf("BWV_OIDC_COMMAND = %q for a command not on the oidc list", v)
	}

	// Without the oidc list, a command no item names still does not run.
	call = stubExec(t)
	standIn(t, notFound, []string{"tsh"})
	if code, err := runAs("glab", nil); code != 1 || err == nil || call.path != "" {
		t.Errorf("runAs(glab) = %d, %v; exec %q; want it refused", code, err, call.path)
	}
}

func TestRunAsDoesNotRepeatTheHandlerDirectory(t *testing.T) {
	path, handlers := oidcFixture(t)
	t.Setenv("PATH", handlers+string(os.PathListSeparator)+path)
	standIn(t, notFound, []string{"tsh"})
	call := stubExec(t)

	_, _ = runAs("tsh", nil)
	if got, _ := envValue(call.envv, "PATH"); got != handlers+string(os.PathListSeparator)+path {
		t.Errorf("PATH = %q, want the handler directory once", got)
	}
}

// A server without OIDC - one started before it existed - still runs
// commands, without the sign-in handler.
func TestRunAsWithAServerThatHasNoOIDC(t *testing.T) {
	path, _ := oidcFixture(t)
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		t.Skipf("no session bus: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	env := func(string) (map[string]string, *dbus.Error) { return map[string]string{"GITLAB_TOKEN": "tok"}, nil }
	if err := conn.ExportMethodTable(map[string]any{"Env": env}, session.ObjectPath, session.Interface); err != nil {
		t.Fatal(err)
	}
	routeClient(t, conn.Names()[0])
	call := stubExec(t)

	if _, err := runAs("glab", nil); err == nil || !strings.Contains(err.Error(), "stubbed") {
		t.Fatalf("runAs() error = %v, want it to reach exec", err)
	}
	if got, _ := envValue(call.envv, "PATH"); got != path || !slices.Contains(call.envv, "GITLAB_TOKEN=tok") {
		t.Errorf("runAs() against a server without OIDC: PATH %q, want %q and the variables", got, path)
	}
}
