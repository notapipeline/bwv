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
	"slices"
	"testing"

	"github.com/godbus/dbus/v5"
	"github.com/notapipeline/bwv/v2/pkg/session"
)

func TestOIDCAndLogin(t *testing.T) {
	var (
		server = sessionBus(t)
		logins = make(chan [2]string, 1)
	)
	methods := map[string]any{
		"OIDC": func() ([]string, *dbus.Error) { return []string{"kubelogin", "tsh"}, nil },
		"Login": func(url, caller string) *dbus.Error {
			if url == "bad" {
				return dbus.NewError(session.ErrFailed, []any{"not a sign-in URL"})
			}
			logins <- [2]string{url, caller}
			return nil
		},
	}
	if err := server.ExportMethodTable(methods, session.ObjectPath, session.Interface); err != nil {
		t.Fatal(err)
	}
	c, err := NewClient(Options{Conn: sessionBus(t), Destination: server.Names()[0]})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	commands, err := c.OIDC(ctx)
	if err != nil || !slices.Equal(commands, []string{"kubelogin", "tsh"}) {
		t.Errorf("OIDC() = %q, %v", commands, err)
	}
	if err := c.Login(ctx, "http://127.0.0.1:1/x", "tsh ← zsh"); err != nil {
		t.Fatalf("Login() error = %v", err)
	}
	if got := <-logins; got != [2]string{"http://127.0.0.1:1/x", "tsh ← zsh"} {
		t.Errorf("Login sent %q", got)
	}
	if err := c.Login(ctx, "bad", "tsh"); err == nil {
		t.Error("Login() refused by the server returned no error")
	}
}
