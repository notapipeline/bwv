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
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/notapipeline/bwv/v2/pkg/types"
)

// Reconciler keeps bwv's own link directory and the sign-in handler in step
// with the vault, as bwv links does, each time the vault syncs.
type Reconciler struct {
	self, dir, handlers string
	grants              func() ([]types.Grant, error)
	logf                func(format string, args ...any)

	// mu serialises reconciliation: syncs may run back to back from
	// different goroutines.
	mu sync.Mutex
	// skipped is what the last reconciliation skipped, so a name that keeps
	// being skipped is logged once, not on every sync.
	skipped []string
}

// NewReconciler keeps links to self in DefaultDir for the commands grants
// names, and the sign-in handler in HandlerDir, logging through logf.
func NewReconciler(self string, grants func() ([]types.Grant, error), logf func(format string, args ...any)) (*Reconciler, error) {
	dir, err := DefaultDir()
	if err != nil {
		return nil, fmt.Errorf("cannot find the link directory: %w", err)
	}
	handlers, err := HandlerDir()
	if err != nil {
		return nil, fmt.Errorf("cannot find the sign-in handler directory: %w", err)
	}
	return &Reconciler{self: self, dir: dir, handlers: handlers, grants: grants, logf: logf}, nil
}

// Reconcile links every command the vault names and removes what it no
// longer does. It never fails: what goes wrong is logged, and the next sync
// tries again. A vault that is not synced, or names no command, changes
// nothing in the link directory, so a bad sync never removes every link.
// Only a change, or a newly skipped name, is logged.
func (r *Reconciler) Reconcile() {
	r.mu.Lock()
	defer r.mu.Unlock()

	var (
		did  Result
		errs []error
	)
	grants, err := r.grants()
	switch commands := Commands(grants); {
	case err != nil:
		errs = append(errs, fmt.Errorf("the vault's commands are not known: %w", err))
	case len(commands) > 0:
		c, err := Link(r.dir, r.self, commands)
		did = c
		errs = append(errs, err)
	}
	h, err := Handlers(r.handlers, r.self)
	errs = append(errs, err)
	did = merge(did, h)

	if err := errors.Join(errs...); err != nil {
		r.logf("[ERROR] links: %v", err)
	}
	if did.Changed() || !slices.Equal(did.Skipped, r.skipped) {
		r.logf("links: %s", summary(did))
	}
	r.skipped = did.Skipped
}

// merge is a and b as one result, names in order.
func merge(a, b Result) Result {
	join := func(x, y []string) []string {
		out := append(slices.Clone(x), y...)
		slices.Sort(out)
		return out
	}
	return Result{
		Created: join(a.Created, b.Created),
		Kept:    join(a.Kept, b.Kept),
		Removed: join(a.Removed, b.Removed),
		Skipped: join(a.Skipped, b.Skipped),
	}
}

// summary is r on one line: what was created, removed and skipped.
func summary(r Result) string {
	var parts []string
	for _, l := range []struct {
		did   Outcome
		names []string
	}{{Created, r.Created}, {Removed, r.Removed}, {Skipped, r.Skipped}} {
		if len(l.names) > 0 {
			parts = append(parts, l.did.String()+" "+strings.Join(l.names, ", "))
		}
	}
	if len(parts) == 0 {
		return "nothing skipped any more"
	}
	return strings.Join(parts, "; ")
}
