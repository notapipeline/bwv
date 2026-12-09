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
	"strings"
	"testing"

	"github.com/notapipeline/bwv/v2/pkg/types"
)

type failClosedCase struct {
	name    string
	secrets []func(*Bwv) types.Secret
	mention []string
}

func failClosedCases(t *testing.T) []failClosedCase {
	one := func(fields map[string]string) []func(*Bwv) types.Secret {
		return []func(*Bwv) types.Secret{item(t, id1, "first", fields)}
	}
	return []failClosedCase{
		{
			name: "conflicting values from two items",
			secrets: []func(*Bwv) types.Secret{
				item(t, id1, "first", map[string]string{"token": "tok-first", "export": "TOKEN:token", "command": "tool"}),
				item(t, id2, "second", map[string]string{"token": "tok-second", "export": "TOKEN:token", "command": "tool"}),
			},
			mention: []string{"TOKEN", "first", "second"},
		},
		{
			name:    "one export of several is broken",
			secrets: one(map[string]string{"token": "tok-first", "export": "GOOD:token,BROKEN:nofield", "command": "tool"}),
			mention: []string{"BROKEN", "nofield", "first"},
		},
		{
			name:    "explicit entry names a missing field",
			secrets: one(map[string]string{"token": "tok-first", "command": "tool=TOKEN=missing"}),
			mention: []string{"TOKEN", "missing"},
		},
		{
			name:    "bare entry without an export field",
			secrets: one(map[string]string{"token": "tok-first", "command": "tool"}),
			mention: []string{"first", "export"},
		},
		{
			name:    "malformed explicit entry",
			secrets: one(map[string]string{"token": "tok-first", "command": "tool=TOKEN"}),
			mention: []string{"tool=TOKEN"},
		},
	}
}

func TestEnvFailsClosed(t *testing.T) {
	for _, tt := range failClosedCases(t) {
		t.Run(tt.name, func(t *testing.T) {
			env, err := vault(t, tt.secrets...).Env("tool")
			if err == nil || env != nil {
				t.Fatalf("Env(tool) = %v, %v; want an error and nothing else", keys(env), err)
			}
			for _, m := range tt.mention {
				if !strings.Contains(err.Error(), m) {
					t.Errorf("error %q does not mention %q", err, m)
				}
			}
			if strings.Contains(err.Error(), "tok-") {
				t.Errorf("error leaks a secret value: %q", err)
			}
		})
	}
}
