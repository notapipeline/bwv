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
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/notapipeline/bwv/v2/pkg/bitw"
	"github.com/notapipeline/bwv/v2/pkg/oidc"
)

// linked is what link did.
type linked struct {
	Created, Kept, Removed, Skipped []string
}

// link makes dir hold a link to self for each command, and no other link to
// self. It never touches a file that is not a link to self, nor makes a link
// for a name that is not a valid command; those are skipped.
func link(dir, self string, commands []string) (linked, error) {
	var r linked
	ours, err := linksTo(self)
	if err != nil {
		return r, err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return r, fmt.Errorf("cannot create %s: %w", dir, err)
	}

	names := slices.Clone(commands)
	slices.Sort(names)
	want := make(map[string]bool, len(names))
	for _, name := range slices.Compact(names) {
		outcome, err := place(filepath.Join(dir, name), self, name, ours)
		if err != nil {
			return r, err
		}
		switch outcome {
		case created:
			r.Created = append(r.Created, name)
		case kept:
			r.Kept = append(r.Kept, name)
		default:
			r.Skipped = append(r.Skipped, name)
			continue
		}
		want[name] = true
	}

	removed, err := removeStale(dir, want, ours)
	r.Removed = removed
	return r, err
}

// linksTo returns whether a path is a link to self.
func linksTo(self string) (func(string) bool, error) {
	selfInfo, err := os.Stat(self)
	if err != nil {
		return nil, fmt.Errorf("cannot stat bwv: %w", err)
	}
	return func(p string) bool {
		if fi, err := os.Lstat(p); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			return false
		}
		info, err := os.Stat(p)
		return err == nil && os.SameFile(info, selfInfo)
	}, nil
}

// place puts a link to self at p for name, a valid command or a name bwv
// answers to itself: created, kept when one is there, or skipped when name is
// neither or another file is.
func place(p, self, name string, ours func(string) bool) (outcome, error) {
	if !bitw.ValidCommand(name) && kindOf(name) == commandShim {
		return skipped, nil
	}
	switch _, err := os.Lstat(p); {
	case err == nil && ours(p):
		return kept, nil
	case err == nil:
		return skipped, nil
	case !errors.Is(err, os.ErrNotExist):
		return skipped, fmt.Errorf("cannot inspect %s: %w", p, err)
	}
	if err := os.Symlink(self, p); err != nil {
		return skipped, fmt.Errorf("cannot link %s: %w", p, err)
	}
	return created, nil
}

// linkHandlers makes dir the sign-in handler: a link to self for each name
// tools look a browser opener up by, and nothing else.
func linkHandlers(dir, self string) (linked, error) {
	return link(dir, self, oidc.OpenerNames)
}
