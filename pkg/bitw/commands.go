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
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/notapipeline/bwv/v2/pkg/types"
)

// CommandField names the cipher field listing, comma separated, the commands
// the cipher's values are given to. An entry is a command name - glab, or
// glab@work for a second account - which receives every variable of the
// export field, or command=VARIABLE=source, which gives VARIABLE from the
// property or custom field source, overriding the export field's VARIABLE for
// that command. A cipher with this field is left out of the session
// environment.
const CommandField = "command"

// commandName is a file name a shim can be linked as: no path separators, no
// leading dot or dash, and at most one @label.
var commandName = regexp.MustCompile(`^[A-Za-z0-9_+][A-Za-z0-9._+-]*(@[A-Za-z0-9_+][A-Za-z0-9._+-]*)?$`)

// grant is a types.Grant with the value it serves.
type grant struct {
	types.Grant
	value string
}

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

// Access lists what the command fields grant, without values: for command, or
// for every command when it is empty. Problems that would make Env fail are on
// the grants they concern.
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
	slices.SortFunc(out, func(a, b types.Grant) int {
		for _, c := range [][2]string{{a.Command, b.Command}, {a.Variable, b.Variable}, {a.Item, b.Item}, {a.ItemID, b.ItemID}} {
			if n := cmp.Compare(c[0], c[1]); n != 0 {
				return n
			}
		}
		return 0
	})
	return out, nil
}

func commandSet(grants []grant) map[string]bool {
	set := make(map[string]bool)
	for _, g := range grants {
		set[g.Command] = true
	}
	return set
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

// grants reads every cipher's command field.
func (b *Bwv) grants() []grant {
	var all []grant
	for _, c := range b.decryptedBodies() {
		if spec, ok := c.Fields[CommandField]; ok {
			all = append(all, cipherGrants(c, spec)...)
		}
	}
	return all
}

// commandEntries is a parsed command field: the commands in the order first
// named, which of them take every export (bare), the variables each names
// itself (explicit), and the entries that could not be read.
type commandEntries struct {
	order    []string
	bare     map[string]bool
	explicit map[string]map[string]string
	problems []grant
}

// cipherGrants reads one cipher's command field.
func cipherGrants(c *DecryptedCipher, spec string) []grant {
	base := types.Grant{Item: c.Name, ItemID: c.ID.String()}
	problem := func(command, format string, args ...any) grant {
		g := base
		g.Command, g.Problem = command, fmt.Sprintf(format, args...)
		return grant{Grant: g}
	}

	e := parseCommandField(spec, problem)
	out := e.problems
	for _, name := range e.order {
		sources := make(map[string]string)
		if e.bare[name] {
			out = append(out, exportSources(c, name, sources, problem)...)
		}
		maps.Copy(sources, e.explicit[name])

		for _, variable := range sortedKeys(sources) {
			g := base
			g.Command, g.Variable, g.Source = name, variable, sources[variable]
			value, ok := c.value(g.Source)
			if !ok {
				g.Problem = fmt.Sprintf("%s: the cipher has no value for %q", variable, g.Source)
			}
			out = append(out, grant{Grant: g, value: value})
		}
	}
	return out
}

// parseCommandField reads the entries of a command field.
func parseCommandField(spec string, problem func(command, format string, args ...any) grant) commandEntries {
	e := commandEntries{bare: make(map[string]bool), explicit: make(map[string]map[string]string)}
	for _, entry := range strings.Split(spec, ",") {
		if entry = strings.TrimSpace(entry); entry == "" {
			continue
		}
		name, rest, mapped := strings.Cut(entry, "=")
		if !ValidCommand(name) {
			e.problems = append(e.problems, problem(name, "command entry %q: %q is not a valid command name", entry, name))
			continue
		}
		if !e.bare[name] && e.explicit[name] == nil {
			e.order = append(e.order, name)
		}
		if !mapped {
			e.bare[name] = true
			continue
		}
		variable, source, ok := strings.Cut(rest, "=")
		if !ok || !envName.MatchString(variable) || source == "" {
			e.problems = append(e.problems, problem(name, "command entry %q is not command=VARIABLE=field", entry))
			continue
		}
		if e.explicit[name] == nil {
			e.explicit[name] = make(map[string]string)
		}
		e.explicit[name][variable] = source
	}
	return e
}

// exportSources adds the cipher's export field to sources for command, and
// returns what could not be read of it.
func exportSources(c *DecryptedCipher, command string, sources map[string]string, problem func(command, format string, args ...any) grant) []grant {
	exports, ok := c.Fields[ExportField]
	if !ok {
		return []grant{problem(command, "command %s takes every variable of the export field, but the cipher has none", command)}
	}
	var problems []grant
	for _, pair := range strings.Split(exports, ",") {
		if pair = strings.TrimSpace(pair); pair == "" {
			continue
		}
		variable, source, ok := strings.Cut(pair, ":")
		if !ok || !envName.MatchString(variable) || source == "" {
			problems = append(problems, problem(command, "export entry %q is not VARIABLE:source", pair))
			continue
		}
		sources[variable] = source
	}
	return problems
}

// sortedKeys is the keys of m in order. (maps.Keys is an iterator from Go
// 1.23; this module targets 1.21.)
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// ValidCommand reports whether name can be a command: a file name a shim can be
// linked as, glab or glab@work, and never bwv itself.
func ValidCommand(name string) bool {
	base, _, _ := strings.Cut(name, "@")
	return commandName.MatchString(name) && base != "bwv"
}
