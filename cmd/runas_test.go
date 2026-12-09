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
	"slices"
	"strings"
	"testing"

	"github.com/godbus/dbus/v5"
	"github.com/notapipeline/bwv/v2/pkg/session"
)

func TestRunAsExecsTheRealCommandWithItsEnvironment(t *testing.T) {
	bin := t.TempDir()
	real := executable(t, bin, "glab")
	t.Setenv("PATH", bin)
	t.Setenv("GITLAB_TOKEN", "stale")
	standInEnv(t, func(command string) (map[string]string, *dbus.Error) {
		if command != "glab@work" {
			return nil, dbus.NewError(session.ErrNotFound, []any{"not found"})
		}
		return map[string]string{"GITLAB_TOKEN": "tok-work"}, nil
	})
	call := stubExec(t)

	if _, err := runAs("glab@work", []string{"mr", "list"}); err == nil || !strings.Contains(err.Error(), "stubbed") {
		t.Fatalf("runAs() error = %v, want it to reach exec", err)
	}
	if call.path != real {
		t.Errorf("exec path = %q, want %q", call.path, real)
	}
	if want := []string{"glab", "mr", "list"}; !slices.Equal(call.argv, want) {
		t.Errorf("exec argv = %q, want %q", call.argv, want)
	}
	if !slices.Contains(call.envv, "GITLAB_TOKEN=tok-work") || slices.Contains(call.envv, "GITLAB_TOKEN=stale") {
		t.Errorf("exec environment does not carry the vault's GITLAB_TOKEN in place of the inherited one")
	}
}
