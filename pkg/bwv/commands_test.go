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
package bwv

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/godbus/dbus/v5"
	"github.com/notapipeline/bwv/v2/pkg/session"
	"github.com/notapipeline/bwv/v2/pkg/types"
)

// newCommandClient stands up a fake bwv answering Env and Access.
func newCommandClient(t *testing.T) *Client {
	t.Helper()
	server := sessionBus(t)
	env := func(command string) (map[string]string, *dbus.Error) {
		switch command {
		case "glab@work":
			return map[string]string{"GITLAB_TOKEN": "tok-work"}, nil
		case "broken":
			return nil, dbus.NewError(session.ErrFailed, []any{`command "broken": cipher "first": conflict`})
		}
		return nil, dbus.NewError(session.ErrNotFound, []any{`command "` + command + `" not found`})
	}
	access := func(command string) (string, *dbus.Error) {
		return `[{"command":"glab@work","variable":"GITLAB_TOKEN","item":"work","item_id":"id","source":"token"}]`, nil
	}
	if err := server.ExportMethodTable(map[string]any{"Env": env, "Access": access}, session.ObjectPath, session.Interface); err != nil {
		t.Fatal(err)
	}
	c, err := NewClient(Options{Conn: sessionBus(t), Destination: server.Names()[0]})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestEnv(t *testing.T) {
	c := newCommandClient(t)
	ctx := context.Background()

	env, err := c.Env(ctx, "glab@work")
	if err != nil {
		t.Fatalf("Env(glab@work) error = %v", err)
	}
	if env["GITLAB_TOKEN"] != "tok-work" || len(env) != 1 {
		t.Errorf("Env(glab@work) returned %d variables, want GITLAB_TOKEN alone", len(env))
	}

	if _, err := c.Env(ctx, "kubectl"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Env(kubectl) error = %v, want ErrNotFound", err)
	}
	if _, err := c.Env(ctx, "broken"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("Env(broken) error = %v, want the server's failure", err)
	}
}

func TestAccess(t *testing.T) {
	grants, err := newCommandClient(t).Access(context.Background(), "")
	if err != nil {
		t.Fatalf("Access() error = %v", err)
	}
	want := []types.Grant{{Command: "glab@work", Variable: "GITLAB_TOKEN", Item: "work", ItemID: "id", Source: "token"}}
	if !slices.Equal(grants, want) {
		t.Errorf("Access() = %+v, want %+v", grants, want)
	}
}
