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
	"os"
	"path/filepath"
	"slices"

	"github.com/notapipeline/bwv/v2/pkg/bitw"
	"github.com/notapipeline/bwv/v2/pkg/oidc"
	"github.com/notapipeline/bwv/v2/pkg/types"
)

// Result is what Link did.
type Result struct {
	Created, Kept, Removed, Skipped []string
}

// Changed is whether Link created or removed anything.
func (r Result) Changed() bool {
	return len(r.Created)+len(r.Removed) > 0
}

// Link makes dir hold a link to self for each command, and no other link to
// self. A name that is not a valid command is skipped.
//
// bwv's own link directory, DefaultDir, holds nothing that is not bwv's: any
// other file, link or directory in it is removed, after checking that dir is a
// real directory resolving to bwv/bin. Any other directory may be shared, as
// ~/bin is: a file there that is not a link to self is never touched, and the
// command it would have been is skipped.
func Link(dir, self string, commands []string) (Result, error) {
	var r Result
	ours, owned, err := prepare(dir, self)
	if err != nil {
		return r, err
	}

	names := slices.Clone(commands)
	slices.Sort(names)
	want := make(map[string]bool, len(names))
	for _, name := range slices.Compact(names) {
		outcome, cleared, err := put(filepath.Join(dir, name), self, name, ours, owned)
		if cleared {
			r.Removed = append(r.Removed, name)
		}
		if err != nil {
			return r, err
		}
		switch outcome {
		case Created:
			r.Created = append(r.Created, name)
		case Kept:
			r.Kept = append(r.Kept, name)
		default:
			r.Skipped = append(r.Skipped, name)
			continue
		}
		want[name] = true
	}

	removed, err := removeStale(dir, want, ours, owned)
	r.Removed = append(r.Removed, removed...)
	slices.Sort(r.Removed)
	return r, err
}

// prepare makes dir ready for links to self, and says whether it is bwv's
// own link directory, checked safe to clear.
func prepare(dir, self string) (ours func(string) bool, owned bool, err error) {
	if ours, err = Ours(self); err != nil {
		return nil, false, err
	}
	if owned, err = isDefault(dir); err != nil {
		return nil, false, err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, false, fmt.Errorf("cannot create %s: %w", dir, err)
	}
	if owned {
		if err := checkOwned(dir); err != nil {
			return nil, false, err
		}
	}
	return ours, owned, nil
}

// put places the link for name at p, in an owned directory first removing
// whatever else is there, which it reports as cleared.
func put(p, self, name string, ours func(string) bool, owned bool) (o Outcome, cleared bool, err error) {
	if owned && validName(name) {
		if cleared, err = clearWay(p, ours); err != nil {
			return Skipped, false, err
		}
	}
	o, err = Place(p, self, name, ours)
	return o, cleared, err
}

// Ours returns whether a path is a link to self.
func Ours(self string) (func(string) bool, error) {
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

// validName is whether bwv may be linked as name: a valid command, or a name
// bwv answers to itself.
func validName(name string) bool {
	return bitw.ValidCommand(name) || slices.Contains(oidc.OpenerNames, name) || name == oidc.HostLinkName
}

// Place puts a link to self at p for name, a valid command or a name bwv
// answers to itself: created, kept when one is there, or skipped when name is
// neither or another file is.
func Place(p, self, name string, ours func(string) bool) (Outcome, error) {
	if !validName(name) {
		return Skipped, nil
	}
	switch _, err := os.Lstat(p); {
	case err == nil && ours(p):
		return Kept, nil
	case err == nil:
		return Skipped, nil
	case !errors.Is(err, os.ErrNotExist):
		return Skipped, fmt.Errorf("cannot inspect %s: %w", p, err)
	}
	if err := os.Symlink(self, p); err != nil {
		return Skipped, fmt.Errorf("cannot link %s: %w", p, err)
	}
	return Created, nil
}

// Handlers makes dir the sign-in handler: a link to self for each name tools
// look a browser opener up by, and nothing else.
func Handlers(dir, self string) (Result, error) {
	return Link(dir, self, oidc.OpenerNames)
}

// Commands are the commands grants name. An oidc entry bwv cannot use names no
// command, and an oidc-connector entry never does; bwv access reports both.
func Commands(grants []types.Grant) []string {
	var commands []string
	for _, g := range grants {
		if g.Rule != "" || (g.OIDC && g.Problem != "") {
			continue
		}
		commands = append(commands, g.Command)
	}
	return commands
}
