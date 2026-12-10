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
	"github.com/notapipeline/bwv/v2/pkg/bwv"
	"github.com/notapipeline/bwv/v2/pkg/links"
	"github.com/notapipeline/bwv/v2/pkg/oidc"
)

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

// shimKind is what bwv started through a link is.
type shimKind int

const (
	// commandShim runs the command it is named after.
	commandShim shimKind = iota
	// openerShim is the browser opener of a command on the oidc list.
	openerShim
	// hostShim is the browser extension's native messaging host.
	hostShim
)

// kindOf is what bwv started as name is.
func kindOf(name string) shimKind {
	switch {
	case slices.Contains(oidc.OpenerNames, name):
		return openerShim
	case name == oidc.HostLinkName:
		return hostShim
	}
	return commandShim
}

// RunShim runs what bwv was started as through a link - a command, a browser
// opener or the native messaging host - and then does not return. Started as
// bwv, it returns at once.
func RunShim() {
	self, err := os.Executable()
	if err != nil {
		return
	}
	name, ok := shimName(os.Args[0], self)
	if !ok {
		return
	}
	run := map[shimKind]func(string, []string){
		commandShim: exitAs,
		openerShim:  exitOpen,
		hostShim:    exitHost,
	}[kindOf(name)]
	run(name, os.Args[1:])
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
	env, err := commandEnv(context.Background(), c, name, command, self)
	if cerr := c.Close(); cerr != nil {
		log.Printf("could not close the bus connection: %v", cerr)
	}
	if err != nil {
		return 1, err
	}

	err = execve(path, append([]string{command}, args...), withEnv(os.Environ(), env))
	return 1, fmt.Errorf("cannot run %s: %w", path, err)
}

// commandEnv is the environment name - command, or command@label - runs
// with: its variables, and when command is on the vault's oidc list the
// sign-in handler, links to self, first on PATH. A command on that list needs
// no variables. Without the handler installed it signs in as it would without
// bwv, with a warning.
func commandEnv(ctx context.Context, c *bwv.Client, name, command, self string) (map[string]string, error) {
	// Without the oidc list - from a server older than it - the command still
	// runs, and signs in as it would without bwv.
	signIn, err := c.OIDC(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "bwv: %s: cannot tell whether it signs in silently: %s\n", command, strings.TrimPrefix(err.Error(), "bwv: "))
	}
	isOIDC := slices.Contains(signIn, command)

	env, err := c.Env(ctx, name)
	switch {
	case isOIDC && errors.Is(err, bwv.ErrNotFound):
		env = make(map[string]string)
	case err != nil:
		return nil, err
	}
	if !isOIDC {
		return env, nil
	}

	handlers, err := links.HandlerDir()
	if err != nil {
		return nil, fmt.Errorf("cannot find the sign-in handler directory: %w", err)
	}
	ours, err := links.Ours(self)
	if err != nil {
		return nil, err
	}
	if !ours(filepath.Join(handlers, "xdg-open")) {
		fmt.Fprintf(os.Stderr, "bwv: %s: the sign-in handler is not installed in %s, so it signs in as it would without bwv; run bwv oidc install\n", command, handlers)
		return env, nil
	}
	env["PATH"] = withHandlers(handlers, os.Getenv("PATH"))
	env[oidc.CommandVar] = command
	return env, nil
}

// withHandlers is path with handlers first, once.
func withHandlers(handlers, path string) string {
	if path == "" {
		return handlers
	}
	if first, _, _ := strings.Cut(path, string(os.PathListSeparator)); first == handlers {
		return path
	}
	return handlers + string(os.PathListSeparator) + path
}
