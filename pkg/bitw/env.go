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
	"slices"
	"strings"

	"github.com/notapipeline/bwv/v2/pkg/types"
)

// Env returns the environment command is given: the variables of every cipher
// whose command field names it exactly. glab@work is a command of its own and
// never receives glab's variables. Any problem with any of them - a missing
// field, a malformed entry, two ciphers giving one variable different values -
// fails the whole call, so a command never runs with part of its credentials.
// Errors name ciphers, variables and fields, never values.
func (b *Bwv) Env(command string) (map[string]string, error) {
	grants := resolve(command, b.grants())
	if len(grants) == 0 {
		return nil, fmt.Errorf("command %q %w", command, types.ErrNotFound)
	}

	var (
		env  = make(map[string]string, len(grants))
		errs []error
	)
	for _, g := range grants {
		if g.Problem != "" {
			errs = append(errs, fmt.Errorf("cipher %q: %s", g.Item, g.Problem))
			continue
		}
		env[g.Variable] = g.value
	}
	if len(errs) > 0 {
		return nil, fmt.Errorf("command %q: %w", command, errors.Join(errs...))
	}
	return env, nil
}

// resolve returns the grants for command, marking a variable two ciphers give
// different values as a conflict on each of them.
func resolve(command string, all []grant) []grant {
	var (
		grants   []grant
		byVar    = make(map[string][]int)
		distinct = make(map[string]map[string]bool)
	)
	for _, g := range all {
		if g.Command != command {
			continue
		}
		grants = append(grants, g)
		if g.Problem != "" {
			continue
		}
		byVar[g.Variable] = append(byVar[g.Variable], len(grants)-1)
		if distinct[g.Variable] == nil {
			distinct[g.Variable] = make(map[string]bool)
		}
		distinct[g.Variable][g.value] = true
	}

	for variable, idx := range byVar {
		if len(distinct[variable]) < 2 {
			continue
		}
		var items []string
		for _, i := range idx {
			items = append(items, fmt.Sprintf("%q", grants[i].Item))
		}
		slices.Sort(items)
		for _, i := range idx {
			grants[i].Problem = fmt.Sprintf("conflict: %s has different values in ciphers %s", variable, strings.Join(items, ", "))
		}
	}
	return grants
}
