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
	"strings"
)

// errNoCommand: no executable of that name on PATH but bwv itself.
var errNoCommand = errors.New("not found on PATH")

// realCommand is the first executable named command on path that is not bwv:
// links to bwv are skipped rather than taken off PATH, so the command and
// everything it starts keep finding the other links. Empty entries, which
// would mean the working directory, are skipped.
func realCommand(command, self, path string) (string, error) {
	selfInfo, err := os.Stat(self)
	if err != nil {
		return "", fmt.Errorf("cannot stat bwv: %w", err)
	}
	for _, dir := range filepath.SplitList(path) {
		if dir == "" {
			continue
		}
		candidate := filepath.Join(dir, command)
		info, err := os.Stat(candidate)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
			continue
		}
		if os.SameFile(info, selfInfo) {
			continue
		}
		return candidate, nil
	}
	return "", errNoCommand
}

// withEnv is environ with env set over it, in environ's order, new variables
// last in name order.
func withEnv(environ []string, env map[string]string) []string {
	var (
		out  = make([]string, 0, len(environ)+len(env))
		seen = make(map[string]bool, len(env))
	)
	for _, kv := range environ {
		name, _, _ := strings.Cut(kv, "=")
		if v, ok := env[name]; ok {
			out = append(out, name+"="+v)
			seen[name] = true
			continue
		}
		out = append(out, kv)
	}
	var added []string
	for name := range env {
		if !seen[name] {
			added = append(added, name)
		}
	}
	slices.Sort(added)
	for _, name := range added {
		out = append(out, name+"="+env[name])
	}
	return out
}
