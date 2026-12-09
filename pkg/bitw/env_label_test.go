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
package bitw

import (
	"errors"
	"maps"
	"testing"

	"github.com/notapipeline/bwv/v2/pkg/types"
)

func TestEnvLabelIsItsOwnCommandWithoutFallback(t *testing.T) {
	b := vault(t,
		item(t, id1, "personal", map[string]string{"token": "tok-personal", "host": "gitlab.com", "export": "GITLAB_TOKEN:token,GITLAB_HOST:host", "command": "glab"}),
		item(t, id2, "work", map[string]string{"token": "tok-work", "export": "GITLAB_TOKEN:token", "command": "glab@work"}),
	)

	env, err := b.Env("glab@work")
	if err != nil {
		t.Fatalf("Env(glab@work) error = %v", err)
	}
	// GITLAB_HOST is the personal item's and must not reach glab@work.
	if want := map[string]string{"GITLAB_TOKEN": "tok-work"}; !maps.Equal(env, want) || env["GITLAB_TOKEN"] != "tok-work" {
		t.Errorf("Env(glab@work) = %v, want only the work item's GITLAB_TOKEN", keys(env))
	}

	env, err = b.Env("glab")
	if err != nil {
		t.Fatalf("Env(glab) error = %v", err)
	}
	if env["GITLAB_TOKEN"] != "tok-personal" || len(env) != 2 {
		t.Errorf("Env(glab) = %v, want the personal item's variables", keys(env))
	}
}

func TestEnvSameValueFromTwoItemsIsNoConflict(t *testing.T) {
	b := vault(t,
		item(t, id1, "first", map[string]string{"token": "tok-same", "export": "TOKEN:token", "command": "tool"}),
		item(t, id2, "second", map[string]string{"token": "tok-same", "export": "TOKEN:token", "command": "tool"}),
	)
	if env, err := b.Env("tool"); err != nil || env["TOKEN"] != "tok-same" {
		t.Errorf("Env(tool) = %v, %v; want TOKEN and no error", keys(env), err)
	}
}

func TestEnvUnknownCommandIsNotFound(t *testing.T) {
	b := vault(t,
		item(t, id1, "work", map[string]string{"token": "tok-work", "export": "GITLAB_TOKEN:token", "command": "glab@work"}),
	)
	for _, command := range []string{"glab", "kubectl"} {
		if _, err := b.Env(command); !errors.Is(err, types.ErrNotFound) {
			t.Errorf("Env(%q) error = %v, want ErrNotFound", command, err)
		}
	}
}
