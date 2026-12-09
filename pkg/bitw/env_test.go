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
	"maps"
	"testing"
)

func TestEnvBareCommandGetsEveryExport(t *testing.T) {
	b := vault(t, item(t, id1, "gitlab.com", map[string]string{
		"token":   "tok-personal",
		"export":  "GITLAB_TOKEN:token,GITLAB_HOST:host",
		"host":    "gitlab.com",
		"command": "glab, gitlab-ci-local",
	}))

	for _, command := range []string{"glab", "gitlab-ci-local"} {
		env, err := b.Env(command)
		if err != nil {
			t.Fatalf("Env(%q) error = %v", command, err)
		}
		want := map[string]string{"GITLAB_TOKEN": "tok-personal", "GITLAB_HOST": "gitlab.com"}
		if !maps.Equal(env, want) {
			t.Errorf("Env(%q) = %v, want %v", command, keys(env), keys(want))
		}
	}
}

func TestEnvExplicitEntryOverridesOnlyItsVariable(t *testing.T) {
	b := vault(t, item(t, id1, "gitlab.com", map[string]string{
		"token":   "tok-full",
		"30d":     "tok-30d",
		"host":    "gitlab.com",
		"export":  "GITLAB_TOKEN:token,GITLAB_HOST:host",
		"command": "glab,glab=GITLAB_TOKEN=30d,renovate=RENOVATE_TOKEN=30d",
	}))

	env, err := b.Env("glab")
	if err != nil {
		t.Fatalf("Env(glab) error = %v", err)
	}
	if want := map[string]string{"GITLAB_TOKEN": "tok-30d", "GITLAB_HOST": "gitlab.com"}; !maps.Equal(env, want) {
		t.Errorf("Env(glab) wrong: GITLAB_TOKEN from 30d = %v, keys %v", env["GITLAB_TOKEN"] == "tok-30d", keys(env))
	}

	// Explicit entries alone grant only what they name, not the export field.
	env, err = b.Env("renovate")
	if err != nil {
		t.Fatalf("Env(renovate) error = %v", err)
	}
	if want := map[string]string{"RENOVATE_TOKEN": "tok-30d"}; !maps.Equal(env, want) {
		t.Errorf("Env(renovate) = %v, want %v", keys(env), keys(want))
	}
}

func TestEnvGathersEveryItemNamingTheCommand(t *testing.T) {
	b := vault(t,
		item(t, id1, "github", map[string]string{"token": "tok-gh", "export": "GITHUB_TOKEN:token", "command": "deploytool"}),
		item(t, id2, "slack", map[string]string{"token": "tok-slack", "export": "SLACK_TOKEN:token", "command": "deploytool"}),
		item(t, id3, "other", map[string]string{"token": "tok-other", "export": "OTHER:token", "command": "glab"}),
	)

	env, err := b.Env("deploytool")
	if err != nil {
		t.Fatalf("Env(deploytool) error = %v", err)
	}
	if want := map[string]string{"GITHUB_TOKEN": "tok-gh", "SLACK_TOKEN": "tok-slack"}; !maps.Equal(env, want) {
		t.Errorf("Env(deploytool) = %v, want %v", keys(env), keys(want))
	}
}
