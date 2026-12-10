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

func TestEnvRefusesCommandNamesBwvReserves(t *testing.T) {
	for _, name := range []string{"bwv", "xdg-open", "x-www-browser", "www-browser", "bwv-oidc-host", "xdg-open@work", "bwv-oidc-host@work"} {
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
			if g.Item == "first" && strings.Contains(g.Problem, name) && strings.Contains(g.Problem, "reserved by bwv") {
				flagged = true
			}
		}
		if !flagged {
			t.Errorf("command %q not reported as reserved by bwv on its item: %+v", name, grants)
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
