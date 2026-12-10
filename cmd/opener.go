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
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/notapipeline/bwv/v2/pkg/bwv"
	"github.com/notapipeline/bwv/v2/pkg/links"
	"github.com/notapipeline/bwv/v2/pkg/oidc"
)

const (
	// loginCallTimeout bounds handing a sign-in to bwv: the command waits on
	// the opener, so it must exit quickly.
	loginCallTimeout = 5 * time.Second
	// maxCallers is how many processes a caller chain names.
	maxCallers = 8
)

// exitOpen runs open as bwv started as name, and exits with its status.
func exitOpen(name string, args []string) {
	code, err := open(name, args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "bwv: %s: %s\n", name, strings.TrimPrefix(err.Error(), "bwv: "))
	}
	os.Exit(code)
}

// open is bwv started as a browser opener - name - by a command on the
// vault's oidc list. A sign-in is handed to bwv, which completes it in the
// background, and open returns 0 at once. Anything else, or a sign-in bwv
// cannot take, replaces bwv with the real opener, which then shows it: a
// sign-in is never lost. It returns only when that cannot run.
func open(name string, args []string) (int, error) {
	if len(args) == 1 && oidc.IsLoginURL(args[0]) {
		err := login(args[0])
		if err == nil {
			return 0, nil
		}
		fmt.Fprintf(os.Stderr, "bwv: %s: cannot sign in silently, opening the browser: %s\n", name, strings.TrimPrefix(err.Error(), "bwv: "))
	}
	return execOpener(name, args)
}

// login hands url to bwv with the process chain that opened it.
func login(url string) error {
	caller, err := callerChain("/proc", os.Getppid())
	if err != nil {
		fmt.Fprintf(os.Stderr, "bwv: cannot read the process chain: %v\n", err)
	}
	if caller == "" {
		if caller = os.Getenv(oidc.CommandVar); caller == "" {
			caller = "an unknown command"
		}
	}

	c, err := newBwvClient(bwv.Options{Timeout: loginCallTimeout})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), loginCallTimeout)
	defer cancel()
	err = c.Login(ctx, url, caller)
	if cerr := c.Close(); cerr != nil {
		log.Printf("could not close the bus connection: %v", cerr)
	}
	return err
}

// execOpener replaces bwv with the real opener of that name, given args, with
// the sign-in handler taken off PATH so nothing it starts comes back to bwv.
func execOpener(name string, args []string) (int, error) {
	self, err := os.Executable()
	if err != nil {
		return 1, fmt.Errorf("cannot find bwv itself: %w", err)
	}
	handlers, err := links.HandlerDir()
	if err != nil {
		return 1, fmt.Errorf("cannot find the sign-in handler directory: %w", err)
	}
	path := withoutDir(os.Getenv("PATH"), handlers)
	real, err := realCommand(name, self, path)
	if err != nil {
		return exitCommandNotFound, fmt.Errorf("%s %w", name, err)
	}

	var env []string
	for _, kv := range withEnv(os.Environ(), map[string]string{"PATH": path}) {
		if !strings.HasPrefix(kv, oidc.CommandVar+"=") {
			env = append(env, kv)
		}
	}
	err = execve(real, append([]string{name}, args...), env)
	return 1, fmt.Errorf("cannot run %s: %w", real, err)
}

// withoutDir is path without any entry that is dir.
func withoutDir(path, dir string) string {
	var keep []string
	for _, d := range filepath.SplitList(path) {
		if filepath.Clean(d) != filepath.Clean(dir) {
			keep = append(keep, d)
		}
	}
	return strings.Join(keep, string(os.PathListSeparator))
}

// callerChain names the processes from pid upward, read from proc -
// "tsh ← kubectl ← zsh ← yakuake" - stopping before pid 1 or the user's
// systemd, and after maxCallers. It fails only when pid itself cannot be
// read; a process further up exiting ends the chain there.
func callerChain(proc string, pid int) (string, error) {
	var names []string
	for len(names) < maxCallers && pid > 1 {
		comm, ppid, err := procEntry(proc, pid)
		if err != nil {
			if len(names) == 0 {
				return "", err
			}
			break
		}
		if comm == "systemd" {
			break
		}
		names = append(names, comm)
		pid = ppid
	}
	return strings.Join(names, " ← "), nil
}

// procEntry reads the command name and parent of pid from proc.
func procEntry(proc string, pid int) (string, int, error) {
	dir := filepath.Join(proc, strconv.Itoa(pid))
	stat, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return "", 0, err
	}
	// The name in stat is in parentheses and may hold any of them; the
	// fields after the last are state, then the parent's pid.
	i := strings.LastIndexByte(string(stat), ')')
	if i < 0 {
		return "", 0, fmt.Errorf("%s/stat is not a process status", dir)
	}
	fields := strings.Fields(string(stat[i+1:]))
	if len(fields) < 2 {
		return "", 0, fmt.Errorf("%s/stat is not a process status", dir)
	}
	ppid, err := strconv.Atoi(fields[1])
	if err != nil {
		return "", 0, fmt.Errorf("%s/stat: parent pid: %w", dir, err)
	}
	comm, err := os.ReadFile(filepath.Join(dir, "comm"))
	if err != nil {
		return "", 0, err
	}
	return strings.TrimSpace(string(comm)), ppid, nil
}
