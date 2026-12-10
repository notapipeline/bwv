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
	"strings"
	"sync"
	"testing"

	"github.com/notapipeline/bwv/v2/pkg/types"
)

// logged collects what a Reconciler logs.
type logged struct {
	mu    sync.Mutex
	lines []string
}

func (l *logged) Printf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmtLine(format, args...))
}

func (l *logged) take() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	lines := l.lines
	l.lines = nil
	return lines
}

// vault stands in for the synced vault's grants.
type vault struct {
	mu       sync.Mutex
	commands []string
	err      error
}

func (v *vault) set(err error, commands ...string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.commands, v.err = commands, err
}

func (v *vault) Grants() ([]types.Grant, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	var grants []types.Grant
	for _, c := range v.commands {
		grants = append(grants, types.Grant{Command: c, Variable: "TOKEN"})
	}
	return grants, v.err
}

func reconcilerFixture(t *testing.T) (r *Reconciler, v *vault, l *logged, self, dir string) {
	t.Helper()
	self, dir = ownedFixture(t)
	v, l = &vault{}, &logged{}
	r, err := NewReconciler(self, v.Grants, l.Printf)
	if err != nil {
		t.Fatalf("NewReconciler() error = %v", err)
	}
	return r, v, l, self, dir
}

func TestReconcileLinksACommandASyncAdds(t *testing.T) {
	r, v, l, self, dir := reconcilerFixture(t)
	v.set(nil, "glab", "tsh")
	r.Reconcile()
	if target, err := os.Readlink(filepath.Join(dir, "tsh")); err != nil || target != self {
		t.Errorf("tsh links to %q, %v; want %q", target, err, self)
	}
	lines := l.take()
	if len(lines) != 1 || !strings.Contains(lines[0], "created tsh") {
		t.Errorf("logged %q, want one line saying tsh was created", lines)
	}
}

func TestReconcileRemovesALinkASyncDrops(t *testing.T) {
	r, v, l, _, dir := reconcilerFixture(t)
	v.set(nil, "glab", "tsh")
	r.Reconcile()
	l.take()
	v.set(nil, "tsh")
	r.Reconcile()
	if got := entries(t, dir); !slices.Equal(got, []string{"tsh"}) {
		t.Errorf("directory holds %q, want tsh alone", got)
	}
	lines := l.take()
	if len(lines) != 1 || !strings.Contains(lines[0], "removed glab") {
		t.Errorf("logged %q, want one line saying glab was removed", lines)
	}
}

func TestReconcileRemovesAndLogsWhatIsNotBwvs(t *testing.T) {
	r, v, l, _, dir := reconcilerFixture(t)
	v.set(nil, "glab")
	r.Reconcile()
	if got := entries(t, dir); !slices.Equal(got, []string{"glab"}) {
		t.Errorf("directory holds %q, want glab alone", got)
	}
	lines := l.take()
	if len(lines) != 1 || !strings.Contains(lines[0], "removed elsewhere, mine, sub") {
		t.Errorf("logged %q, want one line naming elsewhere, mine and sub as removed", lines)
	}
}

func TestReconcileIsQuietWhenNothingChanges(t *testing.T) {
	r, v, l, _, _ := reconcilerFixture(t)
	v.set(nil, "glab", "tsh")
	r.Reconcile()
	l.take()
	r.Reconcile()
	if lines := l.take(); len(lines) != 0 {
		t.Errorf("logged %q on a sync that changed nothing, want nothing", lines)
	}
}

func TestReconcileRemovesNothingForAnIncompleteVault(t *testing.T) {
	for name, set := range map[string]func(*vault){
		"empty":    func(v *vault) { v.set(nil) },
		"unsynced": func(v *vault) { v.set(errors.New("the vault is not synced")) },
	} {
		t.Run(name, func(t *testing.T) {
			r, v, l, _, dir := reconcilerFixture(t)
			set(v)
			r.Reconcile()
			if got, want := entries(t, dir), []string{"elsewhere", "glab", "mine", "sub"}; !slices.Equal(got, want) {
				t.Errorf("directory holds %q, want it untouched %q", got, want)
			}
			for _, line := range l.take() {
				if strings.Contains(line, "removed") {
					t.Errorf("logged %q, want nothing removed", line)
				}
			}
		})
	}
}

// Reconcile has no error to return: a sync never fails because the links
// could not be kept, and the failure is logged.
func TestReconcileLogsAFailure(t *testing.T) {
	r, v, l, _, dir := reconcilerFixture(t)
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	v.set(nil, "glab")
	r.Reconcile()
	lines := l.take()
	if len(lines) == 0 || !strings.Contains(lines[0], "[ERROR]") {
		t.Errorf("logged %q, want the failure logged as an error", lines)
	}
}

func TestReconcileMakesTheSignInHandler(t *testing.T) {
	r, v, _, self, _ := reconcilerFixture(t)
	v.set(nil, "glab")
	r.Reconcile()
	handlers, err := HandlerDir()
	if err != nil {
		t.Fatal(err)
	}
	if target, err := os.Readlink(filepath.Join(handlers, "xdg-open")); err != nil || target != self {
		t.Errorf("xdg-open links to %q, %v; want %q", target, err, self)
	}
}

func TestReconcileBackToBackDoesNotRace(t *testing.T) {
	r, v, l, _, dir := reconcilerFixture(t)
	v.set(nil, "glab", "tsh", "kubectl")
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.Reconcile()
		}()
	}
	wg.Wait()
	if got, want := entries(t, dir), []string{"glab", "kubectl", "tsh"}; !slices.Equal(got, want) {
		t.Errorf("directory holds %q, want %q", got, want)
	}
	for _, line := range l.take() {
		if strings.Contains(line, "[ERROR]") {
			t.Errorf("concurrent reconciliation failed: %s", line)
		}
	}
}
