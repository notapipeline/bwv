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
	"slices"
	"strings"
	"testing"

	"github.com/notapipeline/bwv/v2/pkg/types"
)

const (
	id1 = "11111111-1111-1111-1111-111111111111"
	id2 = "22222222-2222-2222-2222-222222222222"
	id3 = "33333333-3333-3333-3333-333333333333"
)

func vault(t *testing.T, secrets ...func(*Bwv) types.Secret) *Bwv {
	t.Helper()
	b := newTestBwv(t)
	withClient(t, noNetwork{t})
	data := &types.DataFile{}
	for _, s := range secrets {
		data.Sync.Secrets = append(data.Sync.Secrets, s(b))
	}
	b.Secrets.Data = data
	return b
}

func item(t *testing.T, id, name string, fields map[string]string) func(*Bwv) types.Secret {
	return func(b *Bwv) types.Secret {
		return exportSecret(t, b, id, name, &types.Login{Password: encrypt(t, b, "pw-"+name)}, fields)
	}
}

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
		item(t, id1, "github", map[string]string{"token": "tok-gh", "export": "GITHUB_TOKEN:token", "command": "opsctl"}),
		item(t, id2, "slack", map[string]string{"token": "tok-slack", "export": "SLACK_TOKEN:token", "command": "opsctl"}),
		item(t, id3, "other", map[string]string{"token": "tok-other", "export": "OTHER:token", "command": "glab"}),
	)

	env, err := b.Env("opsctl")
	if err != nil {
		t.Fatalf("Env(opsctl) error = %v", err)
	}
	if want := map[string]string{"GITHUB_TOKEN": "tok-gh", "SLACK_TOKEN": "tok-slack"}; !maps.Equal(env, want) {
		t.Errorf("Env(opsctl) = %v, want %v", keys(env), keys(want))
	}
}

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

func TestEnvFailsClosed(t *testing.T) {
	tests := []struct {
		name    string
		secrets []func(*Bwv) types.Secret
		command string
		mention []string
	}{
		{
			name: "conflicting values from two items",
			secrets: []func(*Bwv) types.Secret{
				item(t, id1, "first", map[string]string{"token": "tok-first", "export": "TOKEN:token", "command": "tool"}),
				item(t, id2, "second", map[string]string{"token": "tok-second", "export": "TOKEN:token", "command": "tool"}),
			},
			command: "tool",
			mention: []string{"TOKEN", "first", "second"},
		},
		{
			name: "one export of several is broken",
			secrets: []func(*Bwv) types.Secret{
				item(t, id1, "first", map[string]string{"token": "tok-first", "export": "GOOD:token,BROKEN:nofield", "command": "tool"}),
			},
			command: "tool",
			mention: []string{"BROKEN", "nofield", "first"},
		},
		{
			name: "explicit entry names a missing field",
			secrets: []func(*Bwv) types.Secret{
				item(t, id1, "first", map[string]string{"token": "tok-first", "command": "tool=TOKEN=missing"}),
			},
			command: "tool",
			mention: []string{"TOKEN", "missing"},
		},
		{
			name: "bare entry without an export field",
			secrets: []func(*Bwv) types.Secret{
				item(t, id1, "first", map[string]string{"token": "tok-first", "command": "tool"}),
			},
			command: "tool",
			mention: []string{"first", "export"},
		},
		{
			name: "malformed explicit entry",
			secrets: []func(*Bwv) types.Secret{
				item(t, id1, "first", map[string]string{"token": "tok-first", "command": "tool=TOKEN"}),
			},
			command: "tool",
			mention: []string{"tool=TOKEN"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := vault(t, tt.secrets...)
			env, err := b.Env(tt.command)
			if err == nil {
				t.Fatalf("Env(%q) = %v, want an error", tt.command, keys(env))
			}
			if env != nil {
				t.Errorf("Env(%q) returned %v alongside the error, want nothing", tt.command, keys(env))
			}
			for _, m := range tt.mention {
				if !strings.Contains(err.Error(), m) {
					t.Errorf("error %q does not mention %q", err, m)
				}
			}
			if strings.Contains(err.Error(), "tok-") {
				t.Errorf("error leaks a secret value: %q", err)
			}
		})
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

func TestEnvRefusesInvalidCommandNames(t *testing.T) {
	for _, name := range []string{"../glab", "a/b", ".hidden", "-x", "bwv", "glab@", "@work", "glab@a@b", "has space"} {
		b := vault(t, item(t, id1, "first", map[string]string{"token": "tok", "export": "TOKEN:token", "command": "ok," + name}))
		grants, err := b.Access("")
		if err != nil {
			t.Fatalf("Access() error = %v", err)
		}
		var flagged bool
		for _, g := range grants {
			if g.Command == name && g.Problem == "" {
				t.Errorf("command %q granted, want it refused", name)
			}
			if strings.Contains(g.Problem, name) {
				flagged = true
			}
		}
		if !flagged {
			t.Errorf("command %q not reported as a problem: %+v", name, grants)
		}
	}
}

func TestAccessListsGrantsWithoutValues(t *testing.T) {
	b := vault(t,
		item(t, id1, "gitlab.com", map[string]string{
			"token": "tok-full", "30d": "tok-30d", "host": "gitlab.com",
			"export":  "GITLAB_TOKEN:token,GITLAB_HOST:host",
			"command": "glab,glab=GITLAB_TOKEN=30d",
		}),
		item(t, id2, "work", map[string]string{"token": "tok-work", "export": "GITLAB_TOKEN:token", "command": "glab@work"}),
		item(t, id3, "unmapped", map[string]string{"token": "tok-x", "export": "X:token"}),
	)

	all, err := b.Access("")
	if err != nil {
		t.Fatalf("Access() error = %v", err)
	}
	want := []types.Grant{
		{Command: "glab", Variable: "GITLAB_HOST", Item: "gitlab.com", ItemID: id1, Source: "host"},
		{Command: "glab", Variable: "GITLAB_TOKEN", Item: "gitlab.com", ItemID: id1, Source: "30d"},
		{Command: "glab@work", Variable: "GITLAB_TOKEN", Item: "work", ItemID: id2, Source: "token"},
	}
	if !slices.Equal(all, want) {
		t.Errorf("Access() =\n%+v\nwant\n%+v", all, want)
	}

	one, err := b.Access("glab@work")
	if err != nil {
		t.Fatalf("Access(glab@work) error = %v", err)
	}
	if !slices.Equal(one, want[2:]) {
		t.Errorf("Access(glab@work) = %+v, want %+v", one, want[2:])
	}
}

func TestAccessReportsConflictsForOneCommand(t *testing.T) {
	b := vault(t,
		item(t, id1, "first", map[string]string{"token": "tok-first", "export": "TOKEN:token", "command": "tool"}),
		item(t, id2, "second", map[string]string{"token": "tok-second", "export": "TOKEN:token", "command": "tool"}),
	)
	grants, err := b.Access("tool")
	if err != nil {
		t.Fatalf("Access(tool) error = %v", err)
	}
	for _, g := range grants {
		if !strings.Contains(g.Problem, "conflict") {
			t.Errorf("grant %+v not marked as a conflict", g)
		}
	}
}

func TestExportsSkipsItemsWithACommandField(t *testing.T) {
	b := vault(t,
		item(t, id1, "scoped", map[string]string{"token": "tok-scoped", "export": "SCOPED:token", "command": "glab"}),
		item(t, id2, "session", map[string]string{"token": "tok-session", "export": "SESSION:token"}),
	)
	env, err := b.Exports()
	if err != nil {
		t.Fatalf("Exports() error = %v", err)
	}
	if want := map[string]string{"SESSION": "tok-session"}; !maps.Equal(env, want) {
		t.Errorf("Exports() = %v, want %v", keys(env), keys(want))
	}
}
