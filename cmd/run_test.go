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
	"testing"
)

func TestRunArgs(t *testing.T) {
	for _, tt := range []struct {
		args    []string
		name    string
		rest    []string
		wantErr bool
	}{
		{[]string{"glab@work", "mr", "list"}, "glab@work", []string{"mr", "list"}, false},
		{[]string{"--", "glab", "--help"}, "glab", []string{"--help"}, false},
		{[]string{"--"}, "", nil, true},
		{nil, "", nil, true},
	} {
		name, rest, err := runArgs(tt.args)
		if (err != nil) != tt.wantErr || name != tt.name || !slices.Equal(rest, tt.rest) {
			t.Errorf("runArgs(%q) = %q, %q, %v", tt.args, name, rest, err)
		}
	}
}
