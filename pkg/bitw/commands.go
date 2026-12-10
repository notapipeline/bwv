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
	"regexp"
	"slices"
	"strings"

	"github.com/notapipeline/bwv/v2/pkg/oidc"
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
// linked as, glab or glab@work, and not a name bwv reserves.
func ValidCommand(name string) bool {
	return commandName.MatchString(name) && !reservedCommand(name)
}

// reservedCommand reports whether name, with or without an @label, is one bwv
// answers to itself when started as it - bwv, a browser opener or the native
// messaging host - so a command of that name could never be given variables.
func reservedCommand(name string) bool {
	base, _, _ := strings.Cut(name, "@")
	return base == "bwv" || base == oidc.HostLinkName || slices.Contains(oidc.OpenerNames, base)
}
