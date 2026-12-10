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

	"github.com/notapipeline/bwv/v2/pkg/types"
)

// OIDCField names the cipher field listing, comma separated, the commands
// whose browser sign-ins bwv completes silently. The fields of every cipher
// are unioned. An entry is a command's own name - tsh, never tsh@work: every
// label of a command signs in the same way.
const OIDCField = "oidc"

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
