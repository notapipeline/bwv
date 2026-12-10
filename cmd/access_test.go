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

	"github.com/notapipeline/bwv/v2/pkg/types"
)

func TestPrintGrants(t *testing.T) {
	var b strings.Builder
	printGrants(&b, []types.Grant{
		{Command: "glab", Variable: "GITLAB_TOKEN", Item: "gitlab.com", ItemID: "id1", Source: "30d"},
		{Command: "tool", Variable: "TOKEN", Item: "first", ItemID: "id2", Source: "token", Problem: "conflict: TOKEN has different values"},
	})
	out := b.String()
	for _, want := range []string{"COMMAND", "VARIABLE", "ITEM", "FIELD", "PROBLEM", "glab", "GITLAB_TOKEN", "gitlab.com", "30d", "conflict: TOKEN"} {
		if !strings.Contains(out, want) {
			t.Errorf("output does not contain %q:\n%s", want, out)
		}
	}
}

func TestPrintGrantsShowsOIDCCommands(t *testing.T) {
	var b strings.Builder
	printGrants(&b, []types.Grant{
		{Command: "tsh", Item: "sign-in", ItemID: "id1", Source: "oidc", OIDC: true},
		{Command: "../x", Item: "sign-in", ItemID: "id1", Source: "oidc", OIDC: true, Problem: `oidc entry "../x" is not a valid command name`},
	})
	out := b.String()
	for _, want := range []string{"tsh", "(silent sign-in)", "sign-in", "oidc", `oidc entry "../x"`} {
		if !strings.Contains(out, want) {
			t.Errorf("output does not contain %q:\n%s", want, out)
		}
	}
}

func TestPrintGrantsShowsConnectorRules(t *testing.T) {
	var b strings.Builder
	printGrants(&b, []types.Grant{
		{Rule: "dex.*=corp-github", Item: "dex", ItemID: "id1", Source: "oidc-connector"},
		{Rule: "dex[=x", Item: "dex", ItemID: "id1", Source: "oidc-connector", Problem: `oidc-connector entry "dex[=x": syntax error in pattern`},
	})
	out := b.String()
	for _, want := range []string{"dex.*=corp-github", "(Dex connector)", "dex", "oidc-connector", `oidc-connector entry "dex[=x"`} {
		if !strings.Contains(out, want) {
			t.Errorf("output does not contain %q:\n%s", want, out)
		}
	}
}

func TestLinkedCommandsLeaveOutWhatNamesNoCommand(t *testing.T) {
	got := linkedCommands([]types.Grant{
		{Command: "glab", Variable: "GITLAB_TOKEN", Item: "gitlab.com", Source: "token"},
		{Command: "tsh", Item: "sign-in", Source: "oidc", OIDC: true},
		{Command: "../x", Item: "sign-in", Source: "oidc", OIDC: true, Problem: "not a valid command name"},
		{Rule: "dex.*=corp-github", Item: "dex", Source: "oidc-connector"},
	})
	if want := []string{"glab", "tsh"}; !slices.Equal(got, want) {
		t.Errorf("linkedCommands() = %q, want %q", got, want)
	}
}
