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
	"slices"
	"strings"
	"testing"

	"github.com/godbus/dbus/v5"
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

// oidcFixture puts tsh and glab on PATH, with $XDG_DATA_HOME in a temp dir,
// and returns PATH and the handler directory.
func oidcFixture(t *testing.T) (path, handlers string) {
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
