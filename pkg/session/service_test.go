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
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/notapipeline/bwv/v2/pkg/types"
)

type envCall struct{ unset, set []string }

type fakeManager struct {
	mu       sync.Mutex
	env      []envCall
	restarts []string
	err      error
}

func (f *fakeManager) UnsetAndSetEnvironment(unset, set []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.env = append(f.env, envCall{unset, set})
	return nil
}

func (f *fakeManager) TryRestartUnit(name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.restarts = append(f.restarts, name)
	return nil
}

func (f *fakeManager) calls() ([]envCall, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.env), slices.Clone(f.restarts)
}

func sessionBus(t *testing.T) *dbus.Conn {
	t.Helper()
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		t.Skipf("no session bus: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func TestPublish(t *testing.T) {
	var (
		conn   = sessionBus(t)
		client = sessionBus(t)
		m      = &fakeManager{}
	)
	p, err := newService(conn, fakeVault{}, m, DefaultTarget)
	if err != nil {
		t.Fatal(err)
	}

	obj := client.Object(conn.Names()[0], ObjectPath)
	generation := func() uint64 {
		t.Helper()
		v, err := obj.GetProperty(Interface + ".Generation")
		if err != nil {
			t.Fatal(err)
		}
		return v.Value().(uint64)
	}
	start := generation()
	if start == 0 {
		t.Fatal("Generation starts at 0; it must not repeat across restarts")
	}

	if err := client.AddMatchSignal(dbus.WithMatchObjectPath(ObjectPath), dbus.WithMatchMember("SecretsRotated")); err != nil {
		t.Fatal(err)
	}
	signals := make(chan *dbus.Signal, 8)
	client.Signal(signals)

	// Startup publishes without counting as a rotation.
	if err := p.Publish(map[string]string{"B": "2", "A": "1"}); err != nil {
		t.Fatal(err)
	}
	// Nothing changed: nothing to do.
	if err := p.Publish(map[string]string{"A": "1", "B": "2"}); err != nil {
		t.Fatal(err)
	}
	env, restarts := m.calls()
	if want := []string{"A=1", "B=2", ExportsVar + "=A,B", genVar(start)}; len(env) != 1 || len(env[0].unset) != 0 || !slices.Equal(env[0].set, want) {
		t.Fatalf("environment calls = %v, want one setting %v", env, want)
	}
	if len(restarts) != 0 || generation() != start {
		t.Fatalf("startup publish rotated: restarts %v, generation %d -> %d", restarts, start, generation())
	}

	// A rotation: A changed, B gone, C new.
	if err := p.Publish(map[string]string{"A": "9", "C": "3"}); err != nil {
		t.Fatal(err)
	}
	env, restarts = m.calls()
	if got, want := env[len(env)-1], []string{"A=9", ExportsVar + "=A,C", genVar(start + 1), "C=3"}; !slices.Equal(got.unset, []string{"B"}) || !slices.Equal(got.set, want) {
		t.Errorf("rotation environment call = %v, want unset [B] set %v", got, want)
	}
	if !slices.Equal(restarts, []string{DefaultTarget}) {
		t.Errorf("restarts = %v, want [%s]", restarts, DefaultTarget)
	}
	if got := generation(); got != start+1 {
		t.Errorf("Generation = %d, want %d", got, start+1)
	}
	waitRotated(t, signals, start+1)

	// A failed publish changes nothing and is retried on the next sync.
	m.err = errors.New("bus down")
	if err := p.Publish(map[string]string{"A": "10", "C": "3"}); err == nil {
		t.Fatal("Publish() = nil, want the manager's error")
	}
	if got := generation(); got != start+1 {
		t.Errorf("failed publish moved Generation to %d", got)
	}
	m.err = nil
	if err := p.Publish(map[string]string{"A": "10", "C": "3"}); err != nil {
		t.Fatal(err)
	}
	if got := generation(); got != start+2 {
		t.Errorf("retried publish: Generation = %d, want %d", got, start+2)
	}
	env, _ = m.calls()
	if got := env[len(env)-1].set; !slices.Contains(got, genVar(start+2)) {
		t.Errorf("retried publish set %v, want %s", got, genVar(start+2))
	}
}

func genVar(g uint64) string { return fmt.Sprintf("%s=%d", GenerationVar, g) }

func waitRotated(t *testing.T, signals chan *dbus.Signal, want uint64) {
	t.Helper()
	timeout := time.After(2 * time.Second)
	for {
		select {
		case s := <-signals:
			if s.Name != Interface+".SecretsRotated" {
				continue
			}
			if got := s.Body[0].(uint64); got != want {
				t.Errorf("SecretsRotated(%d), want %d", got, want)
			}
			return
		case <-timeout:
			t.Fatal("no SecretsRotated signal")
		}
	}
}

type fakeVault map[string]any

func (v fakeVault) Lookup(path string, q types.Query) (types.SecretResponse, error) {
	if path == "broken" {
		return types.SecretResponse{}, errors.New("vault exploded")
	}
	message, ok := v[path]
	if !ok {
		return types.SecretResponse{}, fmt.Errorf("path %q %w", path, types.ErrNotFound)
	}
	return types.SecretResponse{Message: map[string]any{"item": message, "query": q}}, nil
}

func TestGet(t *testing.T) {
	var (
		conn   = sessionBus(t)
		client = sessionBus(t)
		vault  = fakeVault{"example/test": "found"}
	)
	if _, err := newService(conn, vault, &fakeManager{}, DefaultTarget); err != nil {
		t.Fatal(err)
	}
	obj := client.Object(conn.Names()[0], ObjectPath)

	var body string
	err := obj.Call(Interface+".Get", 0, "example/test",
		[]string{"username"}, []string{"token"}, []string{"id_rsa"}, true).Store(&body)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"message":{"item":"found","query":{"Properties":["username"],"Fields":["token"],"Attachments":["id_rsa"],"SecureNotes":true}}}`
	if body != want {
		t.Errorf("Get() = %s, want %s", body, want)
	}

	for path, name := range map[string]string{
		"nothing": Interface + ".Error.NotFound",
		"broken":  Interface + ".Error.Failed",
	} {
		err := obj.Call(Interface+".Get", 0, path, []string{}, []string{}, []string{}, false).Err
		var dbusErr dbus.Error
		if !errors.As(err, &dbusErr) || dbusErr.Name != name {
			t.Errorf("Get(%q) error = %v, want %s", path, err, name)
		}
	}
}

// The reserved names are never taken from the vault: they would let an export
// overwrite the generation or hide variables from shells importing the list.
func TestPublishIgnoresReservedExports(t *testing.T) {
	m := &fakeManager{}
	p, err := newService(sessionBus(t), fakeVault{}, m, DefaultTarget)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Publish(map[string]string{"A": "1", GenerationVar: "7", ExportsVar: "X"}); err != nil {
		t.Fatal(err)
	}
	env, _ := m.calls()
	set := env[len(env)-1].set
	if !slices.Contains(set, ExportsVar+"=A") {
		t.Errorf("set %v, want %s=A", set, ExportsVar)
	}
	for _, kv := range set {
		if kv == GenerationVar+"=7" || kv == ExportsVar+"=X" {
			t.Errorf("set %v carries the vault's reserved %q", set, kv)
		}
	}
}

func (v fakeVault) Env(command string) (map[string]string, error) {
	switch command {
	case "glab":
		return map[string]string{"GITLAB_TOKEN": "tok-gitlab"}, nil
	case "broken":
		return nil, errors.New(`cipher "first": conflict`)
	}
	return nil, fmt.Errorf("command %q %w", command, types.ErrNotFound)
}

func (v fakeVault) Access(command string) ([]types.Grant, error) {
	if command == "broken" {
		return nil, errors.New("the vault is not synced")
	}
	return []types.Grant{{Command: "glab", Variable: "GITLAB_TOKEN", Item: "gitlab.com", ItemID: "id", Source: "token"}}, nil
}

func TestEnv(t *testing.T) {
	var (
		conn   = sessionBus(t)
		client = sessionBus(t)
	)
	if _, err := newService(conn, fakeVault{}, &fakeManager{}, DefaultTarget); err != nil {
		t.Fatal(err)
	}
	obj := client.Object(conn.Names()[0], ObjectPath)

	var env map[string]string
	if err := obj.Call(Interface+".Env", 0, "glab").Store(&env); err != nil {
		t.Fatal(err)
	}
	if env["GITLAB_TOKEN"] != "tok-gitlab" || len(env) != 1 {
		t.Errorf("Env(glab) returned %d variables, want GITLAB_TOKEN alone", len(env))
	}

	for command, name := range map[string]string{
		"kubectl": ErrNotFound,
		"broken":  ErrFailed,
	} {
		err := obj.Call(Interface+".Env", 0, command).Err
		var dbusErr dbus.Error
		if !errors.As(err, &dbusErr) || dbusErr.Name != name {
			t.Errorf("Env(%q) error = %v, want %s", command, err, name)
		}
	}
}

func TestAccess(t *testing.T) {
	var (
		conn   = sessionBus(t)
		client = sessionBus(t)
	)
	if _, err := newService(conn, fakeVault{}, &fakeManager{}, DefaultTarget); err != nil {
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
