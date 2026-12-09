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
)

// removeStale removes the links to bwv in dir that are not wanted.
func removeStale(dir string, want map[string]bool, ours func(string) bool) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %w", dir, err)
	}
	var removed []string
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		if want[e.Name()] || !ours(p) {
			continue
		}
		if err := os.Remove(p); err != nil {
			return removed, fmt.Errorf("cannot remove %s: %w", p, err)
		}
		removed = append(removed, e.Name())
	}
	return removed, nil
}

// defaultLinkDir is $XDG_DATA_HOME/bwv/bin, or ~/.local/share/bwv/bin.
func defaultLinkDir() (string, error) {
	return dataDir("bin")
}

// handlerDir holds the sign-in handler, the opener links that commands on the
// vault's oidc list find first on PATH: $XDG_DATA_HOME/bwv/oidc, or
// ~/.local/share/bwv/oidc.
func handlerDir() (string, error) {
	return dataDir("oidc")
}

// dataDir is $XDG_DATA_HOME/bwv/elem..., or ~/.local/share/bwv/elem....
func dataDir(elem ...string) (string, error) {
	if d := os.Getenv("XDG_DATA_HOME"); d != "" {
		return filepath.Join(append([]string{d, "bwv"}, elem...)...), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(append([]string{home, ".local", "share", "bwv"}, elem...)...), nil
}
