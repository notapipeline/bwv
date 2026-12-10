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

func TestConnectorRulesUnionEveryItemInVaultOrder(t *testing.T) {
	b := vault(t,
		item(t, id1, "dex", map[string]string{"oidc-connector": "dex.example.org=ldap, ,dex.*=corp-github"}),
		item(t, id2, "more", map[string]string{"oidc-connector": "dex.example.net=other,*.example.org=fallback"}),
		item(t, id3, "none", map[string]string{"token": "tok"}),
	)
	rules, err := b.ConnectorRules()
	if err != nil {
		t.Fatalf("ConnectorRules() error = %v", err)
	}
	var got []string
	for _, r := range rules {
		got = append(got, r.Pattern()+"="+r.Connector())
	}
	if want := []string{"dex.example.org=ldap", "dex.*=corp-github", "dex.example.net=other", "*.example.org=fallback"}; !slices.Equal(got, want) {
		t.Errorf("ConnectorRules() = %q, want %q", got, want)
	}
	// dex.* in the first item comes before dex.example.net in the second.
	for host, want := range map[string]string{"dex.example.org": "ldap", "dex.example.net": "corp-github", "auth.example.org": "fallback"} {
		if c, _ := rules.For(host); c != want {
			t.Errorf("For(%q) = %q, want %q", host, c, want)
		}
	}
}

func TestConnectorRulesFailOnAnUnsyncedVault(t *testing.T) {
	b := newTestBwv(t)
	b.Secrets.Data = nil
	if _, err := b.ConnectorRules(); err == nil {
		t.Error("ConnectorRules() on an unsynced vault returned no error")
	}
}

func TestConnectorRulesReportMalformedEntriesInAccess(t *testing.T) {
	bad := []string{"dex.example.org", "dex[=github", "dex.example.org=", "dex.example.org=corp github", "=ldap"}
	b := vault(t, item(t, id1, "dex", map[string]string{"oidc-connector": "dex.*=corp-github," + strings.Join(bad, ",")}))
	rules, err := b.ConnectorRules()
	if err != nil {
		t.Fatalf("ConnectorRules() error = %v", err)
	}
	if len(rules) != 1 || rules[0].Connector() != "corp-github" {
		t.Errorf("ConnectorRules() = %v, want only dex.*=corp-github", rules)
	}

	grants, err := b.Access("")
	if err != nil {
		t.Fatalf("Access() error = %v", err)
	}
	for _, entry := range bad {
		var flagged bool
		for _, g := range grants {
			if g.Rule == strings.TrimSpace(entry) && g.Item == "dex" && g.Source == ConnectorField && g.Problem != "" {
				flagged = true
			}
		}
		if !flagged {
			t.Errorf("oidc-connector entry %q not reported as a problem on its item: %+v", entry, grants)
		}
	}
}

func TestConnectorRulesReportAPatternGivenTwoConnectors(t *testing.T) {
	b := vault(t,
		item(t, id1, "first", map[string]string{"oidc-connector": "dex.*=corp-github"}),
		item(t, id2, "second", map[string]string{"oidc-connector": "DEX.*=ldap,dex.*=corp-github"}),
	)
	rules, err := b.ConnectorRules()
	if err != nil {
		t.Fatalf("ConnectorRules() error = %v", err)
	}
	if c, _ := rules.For("dex.example.org"); c != "corp-github" {
		t.Errorf("For(dex.example.org) = %q, want the first rule's corp-github", c)
	}

	grants, err := b.Access("")
	if err != nil {
		t.Fatalf("Access() error = %v", err)
	}
	var problems []string
	for _, g := range grants {
		if g.Source == ConnectorField && g.Problem != "" {
			problems = append(problems, g.Item+": "+g.Rule)
			if !strings.Contains(g.Problem, "corp-github") || !strings.Contains(g.Problem, `"first"`) {
				t.Errorf("conflict problem %q does not name the connector and item that win", g.Problem)
			}
		}
	}
	if want := []string{"second: DEX.*=ldap"}; !slices.Equal(problems, want) {
		t.Errorf("conflicts reported = %q, want %q", problems, want)
	}
}

func TestAccessListsConnectorRulesAfterCommandsInVaultOrder(t *testing.T) {
	b := vault(t,
		item(t, id1, "dex", map[string]string{"oidc-connector": "dex.*=corp-github", "oidc": "tsh"}),
		item(t, id2, "auth", map[string]string{"oidc-connector": "auth.example.org=ldap"}),
	)
	all, err := b.Access("")
	if err != nil {
		t.Fatalf("Access() error = %v", err)
	}
	want := []types.Grant{
		{Command: "tsh", Item: "dex", ItemID: id1, Source: OIDCField, OIDC: true},
		{Rule: "dex.*=corp-github", Item: "dex", ItemID: id1, Source: ConnectorField},
		{Rule: "auth.example.org=ldap", Item: "auth", ItemID: id2, Source: ConnectorField},
	}
	if !slices.Equal(all, want) {
		t.Errorf("Access() =\n%+v\nwant\n%+v", all, want)
	}

	one, err := b.Access("tsh")
	if err != nil {
		t.Fatalf("Access(tsh) error = %v", err)
	}
	if !slices.Equal(one, want[:1]) {
		t.Errorf("Access(tsh) = %+v, want only the command %+v", one, want[:1])
	}
}
