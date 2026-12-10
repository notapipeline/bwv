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
	"slices"
	"strings"
	"testing"

	"github.com/notapipeline/bwv/v2/pkg/types"
)

func TestOIDCUnionsEveryItemsList(t *testing.T) {
	b := vault(t,
		item(t, id1, "sign-in", map[string]string{"oidc": "tsh, kubelogin,,vault"}),
		item(t, id2, "more", map[string]string{"oidc": "gcloud,tsh"}),
		item(t, id3, "none", map[string]string{"token": "tok"}),
	)
	got, err := b.OIDC()
	if err != nil {
		t.Fatalf("OIDC() error = %v", err)
	}
	if want := []string{"gcloud", "kubelogin", "tsh", "vault"}; !slices.Equal(got, want) {
		t.Errorf("OIDC() = %q, want %q", got, want)
	}
}

func TestOIDCFailsOnAnUnsyncedVault(t *testing.T) {
	b := newTestBwv(t)
	b.Secrets.Data = nil
	if _, err := b.OIDC(); err == nil {
		t.Error("OIDC() on an unsynced vault returned no error")
	}
}

func TestOIDCReportsInvalidEntriesInAccess(t *testing.T) {
	b := vault(t, item(t, id1, "sign-in", map[string]string{"oidc": "tsh,../evil,tsh@work,bwv"}))
	got, err := b.OIDC()
	if err != nil {
		t.Fatalf("OIDC() error = %v", err)
	}
	if want := []string{"tsh"}; !slices.Equal(got, want) {
		t.Errorf("OIDC() = %q, want %q", got, want)
	}

	grants, err := b.Access("")
	if err != nil {
		t.Fatalf("Access() error = %v", err)
	}
	for _, bad := range []string{"../evil", "tsh@work", "bwv"} {
		var flagged bool
		for _, g := range grants {
			if g.Command == bad && g.OIDC && g.Item == "sign-in" && strings.Contains(g.Problem, bad) {
				flagged = true
			}
		}
		if !flagged {
			t.Errorf("oidc entry %q not reported as a problem on its item: %+v", bad, grants)
		}
	}
}

func TestOIDCReportsNamesBwvReserves(t *testing.T) {
	reserved := []string{"bwv", "xdg-open", "x-www-browser", "www-browser", "bwv-oidc-host", "xdg-open@work", "bwv-oidc-host@work"}
	b := vault(t, item(t, id1, "sign-in", map[string]string{"oidc": "tsh," + strings.Join(reserved, ",")}))
	got, err := b.OIDC()
	if err != nil {
		t.Fatalf("OIDC() error = %v", err)
	}
	if want := []string{"tsh"}; !slices.Equal(got, want) {
		t.Errorf("OIDC() = %q, want %q", got, want)
	}

	grants, err := b.Access("")
	if err != nil {
		t.Fatalf("Access() error = %v", err)
	}
	for _, name := range reserved {
		var flagged bool
		for _, g := range grants {
			if g.Command == name && g.OIDC && g.Item == "sign-in" && strings.Contains(g.Problem, name) && strings.Contains(g.Problem, "reserved by bwv") {
				flagged = true
			}
		}
		if !flagged {
			t.Errorf("oidc entry %q not reported as reserved by bwv on its item: %+v", name, grants)
		}
	}
}

func TestAccessShowsOIDCCommands(t *testing.T) {
	b := vault(t,
		item(t, id1, "sign-in", map[string]string{"oidc": "tsh"}),
		item(t, id2, "gitlab.com", map[string]string{"token": "tok", "export": "GITLAB_TOKEN:token", "command": "glab"}),
	)
	all, err := b.Access("")
	if err != nil {
		t.Fatalf("Access() error = %v", err)
	}
	want := []types.Grant{
		{Command: "glab", Variable: "GITLAB_TOKEN", Item: "gitlab.com", ItemID: id2, Source: "token"},
		{Command: "tsh", Item: "sign-in", ItemID: id1, Source: OIDCField, OIDC: true},
	}
	if !slices.Equal(all, want) {
		t.Errorf("Access() =\n%+v\nwant\n%+v", all, want)
	}

	one, err := b.Access("tsh")
	if err != nil {
		t.Fatalf("Access(tsh) error = %v", err)
	}
	if !slices.Equal(one, want[1:]) {
		t.Errorf("Access(tsh) = %+v, want %+v", one, want[1:])
	}
}

func TestOIDCItemsStayInTheSessionEnvironment(t *testing.T) {
	b := vault(t, item(t, id1, "session", map[string]string{"token": "tok", "export": "SESSION:token", "oidc": "tsh"}))
	env, err := b.Exports()
	if err != nil {
		t.Fatalf("Exports() error = %v", err)
	}
	if env["SESSION"] != "tok" {
		t.Errorf("an oidc field took the item out of the session environment: %v", keys(env))
	}
}
