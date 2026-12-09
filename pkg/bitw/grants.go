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
	"fmt"
	"maps"

	"github.com/notapipeline/bwv/v2/pkg/types"
)

// grant is a types.Grant with the value it serves.
type grant struct {
	types.Grant
	value string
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
