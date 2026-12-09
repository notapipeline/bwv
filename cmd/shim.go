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
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/notapipeline/bwv/v2/pkg/bitw"
)

// errNoCommand: no executable of that name on PATH but bwv itself.
var errNoCommand = errors.New("not found on PATH")

// exitCommandNotFound is the shell's exit status for a command it cannot find.
const exitCommandNotFound = 127

// execve replaces bwv with the command; a variable so tests can stop short of
// it.
var execve = syscall.Exec

// shimName returns the command bwv was started as through a link: argv0's
// base name when it is neither bwv's own nor bwv.
func shimName(argv0, self string) (string, bool) {
	name := filepath.Base(argv0)
	if name == filepath.Base(self) || name == "bwv" {
		return "", false
	}
	return name, true
}

// RunShim runs the command bwv was started as, when it was started through a
// link, and then does not return. Started as bwv, it returns at once.
func RunShim() {
	self, err := os.Executable()
	if err != nil {
		return
	}
	if name, ok := shimName(os.Args[0], self); ok {
		exitAs(name, os.Args[1:])
	}
}

// exitAs runs command as runAs does, and exits with the reason when it cannot.
func exitAs(name string, args []string) {
	code, err := runAs(name, args)
	// The client's errors already start with "bwv: ".
	fmt.Fprintf(os.Stderr, "bwv: %s: %s\n", name, strings.TrimPrefix(err.Error(), "bwv: "))
	os.Exit(code)
}

// runAs replaces bwv with command - glab, or glab@work, which runs glab -
// given the variables the vault gives it. It returns only when it cannot, with
// the exit status and the reason; it never runs the command with part of its
// variables.
func runAs(name string, args []string) (int, error) {
	command, _, _ := strings.Cut(name, "@")
	if !bitw.ValidCommand(name) {
		return 2, errors.New("not a command name a vault item can name")
	}

	self, err := os.Executable()
	if err != nil {
		return 1, fmt.Errorf("cannot find bwv itself: %w", err)
	}
	path, err := realCommand(command, self, os.Getenv("PATH"))
	if err != nil {
		return exitCommandNotFound, fmt.Errorf("%s %w", command, err)
	}

	c, err := client()
	if err != nil {
		return 1, err
	}
	env, err := c.Env(context.Background(), name)
	if cerr := c.Close(); cerr != nil {
		log.Printf("could not close the bus connection: %v", cerr)
	}
	if err != nil {
		return 1, err
	}

	err = execve(path, append([]string{command}, args...), withEnv(os.Environ(), env))
	return 1, fmt.Errorf("cannot run %s: %w", path, err)
}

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

// outcome is what link did with one command.
type outcome int

const (
	created outcome = iota
	kept
	skipped
	removed
)

func (o outcome) String() string {
	return [...]string{"created", "kept", "skipped", "removed"}[o]
}

// linked is what link did.
type linked struct {
	Created, Kept, Removed, Skipped []string
}

// link makes dir hold a link to self for each command, and no other link to
// self. It never touches a file that is not a link to self, nor makes a link
// for a name that is not a valid command; those are skipped.
func link(dir, self string, commands []string) (linked, error) {
	var r linked
	selfInfo, err := os.Stat(self)
	if err != nil {
		return r, fmt.Errorf("cannot stat bwv: %w", err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return r, fmt.Errorf("cannot create %s: %w", dir, err)
	}

	ours := func(p string) bool {
		if fi, err := os.Lstat(p); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			return false
		}
		info, err := os.Stat(p)
		return err == nil && os.SameFile(info, selfInfo)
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

// place puts a link to self at p for command name: created, kept when one is
// there, or skipped when name is not a valid command or another file is.
func place(p, self, name string, ours func(string) bool) (outcome, error) {
	if !bitw.ValidCommand(name) {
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
	if d := os.Getenv("XDG_DATA_HOME"); d != "" {
		return filepath.Join(d, "bwv", "bin"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "share", "bwv", "bin"), nil
}
