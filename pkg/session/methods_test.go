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
package session

import (
	"errors"
	"fmt"
	"testing"

	"github.com/godbus/dbus/v5"
	"github.com/notapipeline/bwv/v2/pkg/types"
)

func (v fakeVault) Env(command string) (map[string]string, error) {
	switch command {
	case "glab":
		return map[string]string{"GITLAB_TOKEN": "tok-gitlab"}, nil
	case "broken":
		return nil, errors.New(`cipher "first": conflict`)
	}
	return nil, fmt.Errorf("command %q %w", command, types.ErrNotFound)
}

func TestEnv(t *testing.T) {
	var (
		conn   = sessionBus(t)
		client = sessionBus(t)
	)
	if _, err := newService(conn, fakeVault{}, &fakeManager{}, nil, DefaultTarget); err != nil {
		t.Fatal(err)
	}
	obj := client.Object(conn.Names()[0], ObjectPath)

	var env map[string]string
	if err := obj.Call(Interface+".Env", 0, "glab").Store(&env); err != nil {
		t.Fatal(err)
	}
	if env["GITLAB_TOKEN"] != "tok-gitlab" || len(env) != 1 {
		t.Errorf("Env(glab) returned %d variables, want GITLAB_TOKEN alone", len(env))
	}

	for command, name := range map[string]string{
		"kubectl": ErrNotFound,
		"broken":  ErrFailed,
	} {
		err := obj.Call(Interface+".Env", 0, command).Err
		var dbusErr dbus.Error
		if !errors.As(err, &dbusErr) || dbusErr.Name != name {
			t.Errorf("Env(%q) error = %v, want %s", command, err, name)
		}
	}
}
