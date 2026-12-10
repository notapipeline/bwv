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
	"fmt"
	"strings"

	"github.com/notapipeline/bwv/v2/pkg/oidc"
	"github.com/notapipeline/bwv/v2/pkg/types"
)

// OIDCField names the cipher field listing, comma separated, the commands
// whose browser sign-ins bwv completes silently. The fields of every cipher
// are unioned. An entry is a command's own name - tsh, never tsh@work: every
// label of a command signs in the same way.
const OIDCField = "oidc"

// ConnectorField names the cipher field listing, comma separated, the Dex
// connectors silent sign-ins choose: pattern=connector entries, where pattern
// matches the identity provider's host. The fields of every cipher are
// unioned in vault order, and the first matching pattern wins.
const ConnectorField = "oidc-connector"

// OIDC returns the commands the vault's oidc fields name, in order. Entries
// that cannot be a command are left out here and reported by Access.
func (b *Bwv) OIDC() ([]string, error) {
	if b.Secrets == nil || b.Secrets.Data == nil {
		return nil, errors.New("the vault is not synced")
	}
	set := make(map[string]bool)
	for _, g := range b.oidcGrants() {
		if g.Problem == "" {
			set[g.Command] = true
		}
	}
	return sortedKeys(set), nil
}

// oidcGrants reads every cipher's oidc field, one grant per entry.
func (b *Bwv) oidcGrants() []types.Grant {
	var all []types.Grant
	for _, c := range b.decryptedBodies() {
		spec, ok := c.Fields[OIDCField]
		if !ok {
			continue
		}
		for _, name := range strings.Split(spec, ",") {
			if name = strings.TrimSpace(name); name == "" {
				continue
			}
			g := types.Grant{Command: name, Item: c.Name, ItemID: c.ID.String(), Source: OIDCField, OIDC: true}
			switch {
			case reservedCommand(name):
				g.Problem = fmt.Sprintf("oidc entry %q is reserved by bwv", name)
			case !ValidCommand(name):
				g.Problem = fmt.Sprintf("oidc entry %q is not a valid command name", name)
			case strings.Contains(name, "@"):
				g.Problem = fmt.Sprintf("oidc entry %q: name the command without its @label", name)
			}
			all = append(all, g)
		}
	}
	return all
}

// ConnectorRules returns the rules the vault's oidc-connector fields give, in
// vault order. Entries that are malformed, or give a pattern another
// connector than an earlier entry, are left out here and reported by Access.
func (b *Bwv) ConnectorRules() (oidc.ConnectorRules, error) {
	if b.Secrets == nil || b.Secrets.Data == nil {
		return nil, errors.New("the vault is not synced")
	}
	var rules oidc.ConnectorRules
	for _, e := range b.connectorEntries() {
		if e.grant.Problem == "" {
			rules = append(rules, e.rule)
		}
	}
	return rules, nil
}

// connectorEntry is one entry of a cipher's oidc-connector field: the rule it
// gives and, for Access, the grant that reports it.
type connectorEntry struct {
	rule  oidc.ConnectorRule
	grant types.Grant
}

// connectorEntries reads every cipher's oidc-connector field in vault order,
// one entry per rule. A pattern given a connector by an earlier entry keeps
// it: a later entry giving another is a problem, one giving the same is not.
func (b *Bwv) connectorEntries() []connectorEntry {
	var (
		all   []connectorEntry
		first = make(map[string]connectorEntry)
	)
	for _, c := range b.decryptedBodies() {
		spec, ok := c.Fields[ConnectorField]
		if !ok {
			continue
		}
		for _, entry := range strings.Split(spec, ",") {
			if entry = strings.TrimSpace(entry); entry == "" {
				continue
			}
			e := connectorEntry{grant: types.Grant{Rule: entry, Item: c.Name, ItemID: c.ID.String(), Source: ConnectorField}}
			rule, err := oidc.ParseConnectorRule(entry)
			if err != nil {
				e.grant.Problem = fmt.Sprintf("oidc-connector entry %q: %v", entry, err)
				all = append(all, e)
				continue
			}
			e.rule = rule
			if prev, seen := first[rule.Pattern()]; !seen {
				first[rule.Pattern()] = e
			} else if prev.rule.Connector() != rule.Connector() {
				e.grant.Problem = fmt.Sprintf("oidc-connector entry %q: %s already chooses %q in item %q",
					entry, rule.Pattern(), prev.rule.Connector(), prev.grant.Item)
			}
			all = append(all, e)
		}
	}
	return all
}
