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
	"github.com/notapipeline/bwv/v2/pkg/session"
)

func TestRunAsNeverRunsWithoutItsEnvironment(t *testing.T) {
	bin := t.TempDir()
	executable(t, bin, "glab")
	t.Setenv("PATH", bin)
	standInEnv(t, func(string) (map[string]string, *dbus.Error) {
		return nil, dbus.NewError(session.ErrFailed, []any{`cipher "first": conflict`})
	})
	call := stubExec(t)

	code, err := runAs("glab", nil)
	if err == nil || code != 1 {
		t.Errorf("runAs() = %d, %v; want 1 and the server's failure", code, err)
	}
	if call.path != "" {
		t.Errorf("exec ran %q although the environment could not be served", call.path)
	}
}

func TestRunAsCommandNotOnPath(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	call := stubExec(t)
	if code, err := runAs("glab", nil); code != exitCommandNotFound || !errors.Is(err, errNoCommand) {
		t.Errorf("runAs() = %d, %v; want %d, errNoCommand", code, err, exitCommandNotFound)
	}
	if call.path != "" {
		t.Errorf("exec ran %q", call.path)
	}
}
