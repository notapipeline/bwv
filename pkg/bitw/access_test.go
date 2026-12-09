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
	"slices"
	"strings"
	"testing"

	"github.com/notapipeline/bwv/v2/pkg/types"
)

func TestAccessListsGrantsWithoutValues(t *testing.T) {
	b := vault(t,
		item(t, id1, "gitlab.com", map[string]string{
			"token": "tok-full", "30d": "tok-30d", "host": "gitlab.com",
			"export":  "GITLAB_TOKEN:token,GITLAB_HOST:host",
			"command": "glab,glab=GITLAB_TOKEN=30d",
		}),
		item(t, id2, "work", map[string]string{"token": "tok-work", "export": "GITLAB_TOKEN:token", "command": "glab@work"}),
		item(t, id3, "unmapped", map[string]string{"token": "tok-x", "export": "X:token"}),
	)

	all, err := b.Access("")
	if err != nil {
		t.Fatalf("Access() error = %v", err)
	}
	want := []types.Grant{
		{Command: "glab", Variable: "GITLAB_HOST", Item: "gitlab.com", ItemID: id1, Source: "host"},
		{Command: "glab", Variable: "GITLAB_TOKEN", Item: "gitlab.com", ItemID: id1, Source: "30d"},
		{Command: "glab@work", Variable: "GITLAB_TOKEN", Item: "work", ItemID: id2, Source: "token"},
	}
	if !slices.Equal(all, want) {
		t.Errorf("Access() =\n%+v\nwant\n%+v", all, want)
	}

	one, err := b.Access("glab@work")
	if err != nil {
		t.Fatalf("Access(glab@work) error = %v", err)
	}
	if !slices.Equal(one, want[2:]) {
		t.Errorf("Access(glab@work) = %+v, want %+v", one, want[2:])
	}
}

func TestAccessReportsConflictsForOneCommand(t *testing.T) {
	b := vault(t,
		item(t, id1, "first", map[string]string{"token": "tok-first", "export": "TOKEN:token", "command": "tool"}),
		item(t, id2, "second", map[string]string{"token": "tok-second", "export": "TOKEN:token", "command": "tool"}),
	)
	grants, err := b.Access("tool")
	if err != nil {
		t.Fatalf("Access(tool) error = %v", err)
	}
	for _, g := range grants {
		if !strings.Contains(g.Problem, "conflict") {
			t.Errorf("grant %+v not marked as a conflict", g)
		}
	}
}
