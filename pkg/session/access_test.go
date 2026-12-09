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
package session

import (
	"errors"
	"testing"

	"github.com/godbus/dbus/v5"
	"github.com/notapipeline/bwv/v2/pkg/types"
)

func (v fakeVault) Access(command string) ([]types.Grant, error) {
	if command == "broken" {
		return nil, errors.New("the vault is not synced")
	}
	return []types.Grant{{Command: "glab", Variable: "GITLAB_TOKEN", Item: "gitlab.com", ItemID: "id", Source: "token"}}, nil
}

func TestAccess(t *testing.T) {
	var (
		conn   = sessionBus(t)
		client = sessionBus(t)
	)
	if _, err := newService(conn, fakeVault{}, &fakeManager{}, nil, DefaultTarget); err != nil {
		t.Fatal(err)
	}
	obj := client.Object(conn.Names()[0], ObjectPath)

	var body string
	if err := obj.Call(Interface+".Access", 0, "").Store(&body); err != nil {
		t.Fatal(err)
	}
	want := `[{"command":"glab","variable":"GITLAB_TOKEN","item":"gitlab.com","item_id":"id","source":"token"}]`
	if body != want {
		t.Errorf("Access() = %s, want %s", body, want)
	}

	err := obj.Call(Interface+".Access", 0, "broken").Err
	var dbusErr dbus.Error
	if !errors.As(err, &dbusErr) || dbusErr.Name != ErrFailed {
		t.Errorf("Access(broken) error = %v, want %s", err, ErrFailed)
	}
}
