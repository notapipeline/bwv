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
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/godbus/dbus/v5"
	"github.com/notapipeline/bwv/v2/pkg/bwv"
	"github.com/notapipeline/bwv/v2/pkg/session"
)

const signIn = "http://127.0.0.1:40123/3f0c9a2e"

// standInLogin routes the opener's client to a stand-in bwv whose Login
// records what it was given.
func standInLogin(t *testing.T) chan [2]string {
	t.Helper()
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		t.Skipf("no session bus: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	logins := make(chan [2]string, 1)
	login := func(url, caller string) *dbus.Error {
		logins <- [2]string{url, caller}
		return nil
	}
	if err = conn.ExportMethodTable(map[string]any{"Login": login}, session.ObjectPath, session.Interface); err != nil {
		t.Fatal(err)
	}
	routeClient(t, conn.Names()[0])
	return logins
}

// routeClient points the commands' client at destination.
func routeClient(t *testing.T, destination string) {
	t.Helper()
	orig := newBwvClient
	t.Cleanup(func() { newBwvClient = orig })
	newBwvClient = func(o bwv.Options) (*bwv.Client, error) {
		o.Destination = destination
		return bwv.NewClient(o)
	}
}

// openerFixture is PATH holding the handler directory, then a real xdg-open.
func openerFixture(t *testing.T) (real, handlers, path string) {
	t.Helper()
	data := t.TempDir()
	t.Setenv("XDG_DATA_HOME", data)
	handlers = filepath.Join(data, "bwv", "oidc")
	if err := os.MkdirAll(handlers, 0o755); err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	real = executable(t, bin, "xdg-open")
	path = handlers + string(os.PathListSeparator) + bin
	t.Setenv("PATH", path)
	t.Setenv("BWV_OIDC_COMMAND", "tsh")
	return real, handlers, path
}

func TestOpenHandsASignInToBwv(t *testing.T) {
	openerFixture(t)
	logins := standInLogin(t)
	call := stubExec(t)

	code, err := open("xdg-open", []string{signIn})
	if code != 0 || err != nil {
		t.Fatalf("open() = %d, %v; want 0", code, err)
	}
	got := <-logins
	if got[0] != signIn || got[1] == "" {
		t.Errorf("Login(%q, %q), want the sign-in and a caller", got[0], got[1])
	}
	if call.path != "" {
		t.Errorf("exec ran %q for a sign-in bwv took", call.path)
	}
}

func TestOpenPassesAnythingElseToTheRealOpener(t *testing.T) {
	for _, args := range [][]string{
		{"https://example.com/docs"},
		{signIn, "--extra"},
		{},
		{"/tmp/report.pdf"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			real, handlers, _ := openerFixture(t)
			standInLogin(t)
			call := stubExec(t)

			_, _ = open("xdg-open", args)
			if call.path != real || !slices.Equal(call.argv, append([]string{"xdg-open"}, args...)) {
				t.Fatalf("exec %q %q, want %q with the same arguments", call.path, call.argv, real)
			}
			if path, _ := envValue(call.envv, "PATH"); strings.Contains(path, handlers) {
				t.Errorf("the real opener's PATH %q still holds the handler directory", path)
			}
			if _, ok := envValue(call.envv, "BWV_OIDC_COMMAND"); ok {
				t.Errorf("the real opener was given BWV_OIDC_COMMAND")
			}
		})
	}
}

func TestOpenNeverLosesASignInWhenBwvIsAway(t *testing.T) {
	real, _, _ := openerFixture(t)
	routeClient(t, "io.github.notapipeline.Bwv.Test.Nobody")
	call := stubExec(t)

	_, _ = open("xdg-open", []string{signIn})
	if call.path != real || !slices.Equal(call.argv, []string{"xdg-open", signIn}) {
		t.Errorf("exec %q %q, want the real opener with the sign-in", call.path, call.argv)
	}
}

func TestOpenWithoutARealOpener(t *testing.T) {
	_, handlers, _ := openerFixture(t)
	t.Setenv("PATH", handlers)
	call := stubExec(t)
	if code, err := open("xdg-open", []string{"https://example.com/"}); code != exitCommandNotFound || err == nil {
		t.Errorf("open() = %d, %v; want %d", code, err, exitCommandNotFound)
	}
	if call.path != "" {
		t.Errorf("exec ran %q", call.path)
	}
}

// proc writes a fake /proc entry for pid.
func proc(t *testing.T, root string, pid, ppid int, comm string) {
	t.Helper()
	dir := filepath.Join(root, fmt.Sprint(pid))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	stat := fmt.Sprintf("%d (%s) S %d 1 1 0 -1 4194304", pid, comm, ppid)
	if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(stat), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "comm"), []byte(comm+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCallerChain(t *testing.T) {
	root := t.TempDir()
	proc(t, root, 1, 0, "systemd")
	proc(t, root, 900, 1, "systemd")
	proc(t, root, 1000, 900, "yakuake")
	proc(t, root, 1001, 1000, "zsh")
	proc(t, root, 1002, 1001, "kubectl")
	proc(t, root, 1003, 1002, "tsh (x) y")

	got, err := callerChain(root, 1003)
	if err != nil {
		t.Fatal(err)
	}
	if want := "tsh (x) y ← kubectl ← zsh ← yakuake"; got != want {
		t.Errorf("callerChain() = %q, want %q", got, want)
	}
}

func TestCallerChainStopsAtEightAndAtPidOne(t *testing.T) {
	root := t.TempDir()
	for pid := 2; pid <= 20; pid++ {
		proc(t, root, pid, pid-1, fmt.Sprintf("p%d", pid))
	}
	proc(t, root, 1, 0, "init")
	got, err := callerChain(root, 20)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(got, " ← ") + 1; n != 8 || !strings.HasPrefix(got, "p20 ← ") {
		t.Errorf("callerChain() = %q, want the first 8 processes", got)
	}

	got, err = callerChain(root, 3)
	if err != nil || got != "p3 ← p2" {
		t.Errorf("callerChain() = %q, %v; want it to stop before pid 1", got, err)
	}
}

func TestCallerChainOfAVanishedProcess(t *testing.T) {
	if _, err := callerChain(t.TempDir(), 1234); err == nil {
		t.Error("callerChain() of a process with no /proc entry returned no error")
	}
	root := t.TempDir()
	proc(t, root, 10, 9, "tsh")
	if got, err := callerChain(root, 10); err != nil || got != "tsh" {
		t.Errorf("callerChain() = %q, %v; want what could be read", got, err)
	}
}
