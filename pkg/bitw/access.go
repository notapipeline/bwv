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
	"cmp"
	"errors"
	"slices"

	"github.com/notapipeline/bwv/v2/pkg/types"
)

// Access lists what the command fields grant, without values: for command, or
// for every command when it is empty, followed by the entries of the oidc
// fields that name it. Problems that would make Env fail are on the grants
// they concern, and so are oidc entries that cannot be a command. For every
// command, the oidc-connector entries follow, in vault order, each with its
// problem when it is not used.
func (b *Bwv) Access(command string) ([]types.Grant, error) {
	if b.Secrets == nil || b.Secrets.Data == nil {
		return nil, errors.New("the vault is not synced")
	}

	all := b.grants()
	commands := []string{command}
	if command == "" {
		commands = sortedKeys(commandSet(all))
	}

	var out []types.Grant
	for _, c := range commands {
		for _, g := range resolve(c, all) {
			out = append(out, g.Grant)
		}
	}
	for _, g := range b.oidcGrants() {
		if command == "" || g.Command == command {
			out = append(out, g)
		}
	}
	slices.SortFunc(out, compareGrants)
	if command == "" {
		for _, e := range b.connectorEntries() {
			out = append(out, e.grant)
		}
	}
	return out, nil
}

// compareGrants orders grants by command, variable, item and item id.
func compareGrants(a, b types.Grant) int {
	for _, c := range [][2]string{{a.Command, b.Command}, {a.Variable, b.Variable}, {a.Item, b.Item}, {a.ItemID, b.ItemID}} {
		if n := cmp.Compare(c[0], c[1]); n != 0 {
			return n
		}
	}
	return 0
}

func commandSet(grants []grant) map[string]bool {
	set := make(map[string]bool)
	for _, g := range grants {
		set[g.Command] = true
	}
	return set
}
