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
)

// removeStale removes the links to bwv in dir that are not wanted, and when
// dir is owned, everything else that is not.
func removeStale(dir string, want map[string]bool, ours func(string) bool, owned bool) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %w", dir, err)
	}
	var removed []string
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		if mine := ours(p); (want[e.Name()] && mine) || (!owned && !mine) {
			continue
		}
		if err := os.RemoveAll(p); err != nil {
			return removed, fmt.Errorf("cannot remove %s: %w", p, err)
		}
		removed = append(removed, e.Name())
	}
	return removed, nil
}

// clearWay removes what is at p in an owned directory when it is not a link to
// bwv, and says whether it did.
func clearWay(p string, ours func(string) bool) (bool, error) {
	switch _, err := os.Lstat(p); {
	case errors.Is(err, os.ErrNotExist):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("cannot inspect %s: %w", p, err)
	case ours(p):
		return false, nil
	}
	if err := os.RemoveAll(p); err != nil {
		return false, fmt.Errorf("cannot remove %s: %w", p, err)
	}
	return true, nil
}

// isDefault is whether dir is bwv's own link directory, DefaultDir.
func isDefault(dir string) (bool, error) {
	def, err := DefaultDir()
	if err != nil {
		return false, fmt.Errorf("cannot find the link directory: %w", err)
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return false, err
	}
	if def, err = filepath.Abs(def); err != nil {
		return false, err
	}
	return abs == def, nil
}

// checkOwned refuses to clear dir unless it is a directory, not a link, that
// resolves to a path ending in bwv/bin: a data directory pointing at $HOME,
// or a bwv directory linked elsewhere, must not have that place cleared.
func checkOwned(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("cannot inspect %s: %w", dir, err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory, so bwv will not clear it", dir)
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return fmt.Errorf("cannot resolve %s: %w", dir, err)
	}
	if filepath.Base(real) != "bin" || filepath.Base(filepath.Dir(real)) != "bwv" {
		return fmt.Errorf("%s resolves to %s, not a bwv/bin directory, so bwv will not clear it", dir, real)
	}
	return nil
}

// DefaultDir is bwv's own link directory: $XDG_DATA_HOME/bwv/bin, or
// ~/.local/share/bwv/bin.
func DefaultDir() (string, error) {
	return DataDir("bin")
}

// HandlerDir holds the sign-in handler, the opener links that commands on the
// vault's oidc list find first on PATH: $XDG_DATA_HOME/bwv/oidc, or
// ~/.local/share/bwv/oidc.
func HandlerDir() (string, error) {
	return DataDir("oidc")
}

// DataDir is $XDG_DATA_HOME/bwv/elem..., or ~/.local/share/bwv/elem....
func DataDir(elem ...string) (string, error) {
	if d := os.Getenv("XDG_DATA_HOME"); d != "" {
		return filepath.Join(append([]string{d, "bwv"}, elem...)...), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(append([]string{home, ".local", "share", "bwv"}, elem...)...), nil
}
