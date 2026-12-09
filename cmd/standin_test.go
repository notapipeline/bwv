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
	"testing"

	"github.com/godbus/dbus/v5"
	"github.com/notapipeline/bwv/v2/pkg/bwv"
	"github.com/notapipeline/bwv/v2/pkg/session"
)

// standInEnv routes the commands' client to a stand-in bwv answering Env, and
// OIDC with no commands.
func standInEnv(t *testing.T, env func(string) (map[string]string, *dbus.Error)) {
	t.Helper()
	standIn(t, env, []string{})
}

// standIn routes the commands' client to a stand-in bwv answering Env, and
// OIDC with oidc.
func standIn(t *testing.T, env func(string) (map[string]string, *dbus.Error), oidc []string) {
	t.Helper()
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		t.Skipf("no session bus: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err = conn.ExportMethodTable(map[string]any{
		"Env":  env,
		"OIDC": func() ([]string, *dbus.Error) { return oidc, nil },
	}, session.ObjectPath, session.Interface); err != nil {
		t.Fatal(err)
	}
	orig := newBwvClient
	t.Cleanup(func() { newBwvClient = orig })
	newBwvClient = func(o bwv.Options) (*bwv.Client, error) {
		o.Destination = conn.Names()[0]
		return bwv.NewClient(o)
	}
}

type execCall struct {
	path       string
	argv, envv []string
}

func stubExec(t *testing.T) *execCall {
	t.Helper()
	var call execCall
	orig := execve
	t.Cleanup(func() { execve = orig })
	execve = func(path string, argv, envv []string) error {
		call = execCall{path, argv, envv}
		return errors.New("stubbed")
	}
	return &call
}
