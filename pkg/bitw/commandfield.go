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

import "strings"

// commandEntries is a parsed command field: the commands in the order first
// named, which of them take every export (bare), the variables each names
// itself (explicit), and the entries that could not be read.
type commandEntries struct {
	order    []string
	bare     map[string]bool
	explicit map[string]map[string]string
	problems []grant
}

// parseCommandField reads the entries of a command field.
func parseCommandField(spec string, problem func(command, format string, args ...any) grant) commandEntries {
	e := commandEntries{bare: make(map[string]bool), explicit: make(map[string]map[string]string)}
	for _, entry := range strings.Split(spec, ",") {
		if entry = strings.TrimSpace(entry); entry == "" {
			continue
		}
		name, rest, mapped := strings.Cut(entry, "=")
		if reservedCommand(name) {
			e.problems = append(e.problems, problem(name, "command entry %q: %q is reserved by bwv", entry, name))
			continue
		}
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
