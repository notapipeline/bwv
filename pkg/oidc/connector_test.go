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
package oidc

import (
	"errors"
	"path"
	"strings"
	"testing"
)

func mustRule(t *testing.T, entry string) ConnectorRule {
	t.Helper()
	r, err := ParseConnectorRule(entry)
	if err != nil {
		t.Fatalf("ParseConnectorRule(%q) error = %v", entry, err)
	}
	return r
}

func TestParseConnectorRule(t *testing.T) {
	for entry, want := range map[string][2]string{
		"dex.*=corp-github":           {"dex.*", "corp-github"},
		" dex.example.org = ldap ":    {"dex.example.org", "ldap"},
		"DEX.Example.org=corp.GitHub": {"dex.example.org", "corp.GitHub"},
		"*=a_b-c.9":                   {"*", "a_b-c.9"},
	} {
		r := mustRule(t, entry)
		if r.Pattern() != want[0] || r.Connector() != want[1] {
			t.Errorf("ParseConnectorRule(%q) = %q=%q, want %q=%q", entry, r.Pattern(), r.Connector(), want[0], want[1])
		}
	}
}

func TestParseConnectorRuleRefusesMalformedEntries(t *testing.T) {
	for entry, why := range map[string]string{
		"dex.example.org":             "pattern=connector",
		"=corp-github":                "no host pattern",
		"dex[.example.org=github":     path.ErrBadPattern.Error(),
		"x*\\=github":                 path.ErrBadPattern.Error(),
		"dex.example.org=":            "no connector",
		"dex.example.org=  ":          "no connector",
		"dex.example.org=corp github": "A-Z",
		"dex.example.org=corp&x=y":    "A-Z",
		"dex.example.org=a=b":         "A-Z",
		"dex.example.org=café":        "A-Z",
	} {
		_, err := ParseConnectorRule(entry)
		if err == nil {
			t.Errorf("ParseConnectorRule(%q) accepted a malformed entry", entry)
			continue
		}
		if !strings.Contains(err.Error(), why) {
			t.Errorf("ParseConnectorRule(%q) error = %q, want it to say %q", entry, err, why)
		}
	}
	if _, err := ParseConnectorRule("dex[=github"); !errors.Is(err, path.ErrBadPattern) {
		t.Errorf("a bad pattern's error = %v, want it to wrap path.ErrBadPattern", err)
	}
}

func TestConnectorRulesForTakesTheFirstMatch(t *testing.T) {
	rules := ConnectorRules{
		mustRule(t, "dex.example.org=ldap"),
		mustRule(t, "dex.*=corp-github"),
		mustRule(t, "*.example.org=other"),
	}
	for host, want := range map[string]string{
		"dex.example.org":  "ldap",
		"DEX.example.org":  "ldap",
		"dex.example.net":  "corp-github",
		"auth.example.org": "other",
		"example.com":      "",
	} {
		got, ok := rules.For(host)
		if got != want || ok != (want != "") {
			t.Errorf("For(%q) = %q, %v, want %q", host, got, ok, want)
		}
	}
	if _, ok := ConnectorRules(nil).For("dex.example.org"); ok {
		t.Error("no rules chose a connector")
	}
}

const dexAuth = "https://dex.example.org:5556/auth?client_id=kubelogin&redirect_uri=http%3A%2F%2Flocalhost%3A8000&state=s&scope=openid+email"

func TestConnectorRulesApply(t *testing.T) {
	rules := ConnectorRules{mustRule(t, "dex.*=corp-github")}
	for _, tt := range []struct {
		name, url, want, connector string
	}{
		{"match, port ignored, other parameters kept in order", dexAuth, dexAuth + "&connector_id=corp-github", "corp-github"},
		{"no match", "https://auth.example.org/auth?redirect_uri=http%3A%2F%2Flocalhost%3A8000", "https://auth.example.org/auth?redirect_uri=http%3A%2F%2Flocalhost%3A8000", ""},
		{"connector_id already chosen", dexAuth + "&connector_id=ldap", dexAuth + "&connector_id=ldap", ""},
		{"empty connector_id is still chosen", dexAuth + "&connector_id=", dexAuth + "&connector_id=", ""},
		{"no query", "https://dex.example.org/auth", "https://dex.example.org/auth?connector_id=corp-github", "corp-github"},
		{"fragment kept", "https://dex.example.org/auth?a=1#f", "https://dex.example.org/auth?a=1&connector_id=corp-github#f", "corp-github"},
		{"unparsable", "::not a url", "::not a url", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, connector, ok := rules.Apply(tt.url)
			if got != tt.want || connector != tt.connector || ok != (tt.connector != "") {
				t.Errorf("Apply(%q) = %q, %q, %v, want %q, %q", tt.url, got, connector, ok, tt.want, tt.connector)
			}
		})
	}
}

func TestAnAppliedConnectorKeepsTheSignInURL(t *testing.T) {
	got, _, ok := ConnectorRules{mustRule(t, "dex.*=corp-github")}.Apply(dexAuth)
	if !ok || !IsLoginURL(got) {
		t.Errorf("Apply(%q) = %q, %v: no longer a sign-in URL", dexAuth, got, ok)
	}
}
