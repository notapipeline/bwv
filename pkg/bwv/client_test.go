/*
 *   Copyright 2025 Martin Proffitt <mproffitt@choclab.net>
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
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/notapipeline/bwv/v2/pkg/session"
	"github.com/notapipeline/bwv/v2/pkg/types"
)

func sessionBus(t *testing.T) *dbus.Conn {
	t.Helper()
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		t.Skipf("no session bus: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// newTestClient stands up a fake bwv on the session bus that answers Get with
// handler, and returns a Client pointed at it. queries records what the client
// asked for.
func newTestClient(t *testing.T, handler func(path string, q types.Query) (any, *dbus.Error)) (*Client, func() []types.Query) {
	t.Helper()

	var (
		mu      sync.Mutex
		queries []types.Query
	)
	server := sessionBus(t)
	get := func(path string, properties, fields, attachments []string, secureNotes bool) (string, *dbus.Error) {
		q := types.Query{Properties: properties, Fields: fields, Attachments: attachments, SecureNotes: secureNotes}
		mu.Lock()
		queries = append(queries, q)
		mu.Unlock()
		message, dbusErr := handler(path, q)
		if dbusErr != nil {
			return "", dbusErr
		}
		b, err := json.Marshal(types.SecretResponse{Message: message})
		if err != nil {
			t.Fatal(err)
		}
		return string(b), nil
	}
	if err := server.ExportMethodTable(map[string]any{"Get": get}, session.ObjectPath, session.Interface); err != nil {
		t.Fatal(err)
	}

	c, err := NewClient(Options{Conn: sessionBus(t), Destination: server.Names()[0]})
	if err != nil {
		t.Fatal(err)
	}
	return c, func() []types.Query {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(queries)
	}
}

func respond(message any) func(string, types.Query) (any, *dbus.Error) {
	return func(string, types.Query) (any, *dbus.Error) { return message, nil }
}

func TestGetProperties(t *testing.T) {
	c, queries := newTestClient(t, respond(map[string]any{
		"name":      "acmecorp",
		"company":   "Acme Corp Ltd",
		"firstname": "Oliver",
	}))

	got, err := c.GetProperties(context.Background(), "choclab/customers/acmecorp", "company", "firstname")
	if err != nil {
		t.Fatal(err)
	}

	want := map[string]string{"company": "Acme Corp Ltd", "firstname": "Oliver"}
	if len(got) != len(want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}

	// name is asked for so the server never collapses the response to
	// {"value": x}, but it must not leak into the result.
	if props := queries()[0].Properties; !slices.Contains(props, "name") {
		t.Errorf("properties %q should have carried name", props)
	}
	if _, ok := got["name"]; ok {
		t.Error("name should have been dropped from the result")
	}
}

func TestGetFieldsAsksForFields(t *testing.T) {
	c, queries := newTestClient(t, respond(map[string]any{"name": "github.com", "token": "t"}))

	if _, err := c.GetFields(context.Background(), "development/github.com", "token"); err != nil {
		t.Fatal(err)
	}
	q := queries()[0]
	if !slices.Equal(q.Fields, []string{"token"}) || !slices.Equal(q.Properties, []string{"name"}) {
		t.Errorf("asked for %+v, want fields [token] and properties [name]", q)
	}
}

// Asking for a property the item does not have must not hand back the whole
// item, which is what the server returns in that case.
func TestGetPropertiesNoSelection(t *testing.T) {
	for _, tt := range []struct {
		name    string
		message any
	}{
		{"only the name comes back", map[string]any{"name": "id_rsa.acmecorp"}},
		{"server falls back to whole items", []any{map[string]any{
			"name":        "id_rsa.acmecorp",
			"attachments": map[string]any{"id_rsa.acmecorp": "c3NoLXByaXZhdGUta2V5"},
		}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c, _ := newTestClient(t, respond(tt.message))

			got, err := c.GetProperties(context.Background(), "*/id_rsa.acmecorp", "notes")
			if !errors.Is(err, ErrNoSelection) {
				t.Fatalf("err = %v, want ErrNoSelection", err)
			}
			if got != nil {
				t.Errorf("got %+v, want nothing", got)
			}
		})
	}
}

func TestGetPropertiesMultipleItems(t *testing.T) {
	c, _ := newTestClient(t, respond(map[string]any{
		"11111111-1111-1111-1111-111111111111": map[string]any{"name": "one", "username": "a"},
		"22222222-2222-2222-2222-222222222222": map[string]any{"name": "two", "username": "b"},
	}))

	if _, err := c.GetProperties(context.Background(), "choclab/*", "username"); !errors.Is(err, ErrMultipleItems) {
		t.Fatalf("err = %v, want ErrMultipleItems", err)
	}
}

func TestGetReturnsTypedCiphers(t *testing.T) {
	c, _ := newTestClient(t, respond([]any{map[string]any{
		"id":       "33333333-3333-3333-3333-333333333333",
		"name":     "acmecorp",
		"type":     4,
		"notes":    "a note",
		"identity": map[string]any{"company": "Acme Corp Ltd"},
	}}))

	got, err := c.Get(context.Background(), "choclab/customers/acmecorp")
	if err != nil {
		t.Fatal(err)
	}

	if len(got) != 1 {
		t.Fatalf("got %d ciphers, want 1", len(got))
	}
	if got[0].Name != "acmecorp" || got[0].Type != 4 {
		t.Errorf("got %+v, want the acmecorp identity", got[0])
	}
	if got[0].Notes != "a note" {
		t.Errorf("Notes = %q, want %q", got[0].Notes, "a note")
	}
	if got[0].Identity["company"] != "Acme Corp Ltd" {
		t.Errorf("identity = %+v, want the company", got[0].Identity)
	}
}

func TestGetAttachmentsDecodes(t *testing.T) {
	c, _ := newTestClient(t, respond(map[string]any{
		"name":       "some-item",
		"secret.txt": base64.StdEncoding.EncodeToString([]byte("hello")),
	}))

	got, err := c.GetAttachments(context.Background(), "example/test", "secret.txt")
	if err != nil {
		t.Fatal(err)
	}
	if string(got["secret.txt"]) != "hello" {
		t.Errorf("got %q, want %q", got["secret.txt"], "hello")
	}
}

func TestNoNamesRequested(t *testing.T) {
	c, queries := newTestClient(t, respond(nil))

	if _, err := c.GetFields(context.Background(), "example/test"); err == nil {
		t.Fatal("expected an error when no fields are named")
	}
	if len(queries()) != 0 {
		t.Errorf("made %d requests, want none", len(queries()))
	}
}

func TestNotFound(t *testing.T) {
	c, _ := newTestClient(t, func(path string, _ types.Query) (any, *dbus.Error) {
		return nil, dbus.NewError(session.ErrNotFound, []any{"path '" + path + "' not found"})
	})

	_, err := c.GetFields(context.Background(), "nothing", "token")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

// With Retry set, the client waits out a bwv that is not on the bus yet, then
// gives up.
func TestRetryWhileBwvIsAbsent(t *testing.T) {
	const retry = 300 * time.Millisecond
	c, err := NewClient(Options{Conn: sessionBus(t), Destination: "io.github.notapipeline.BwvTest.Absent", Retry: retry})
	if err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	if _, err = c.Get(context.Background(), "example/test"); err == nil {
		t.Fatal("expected an error with nothing on the bus")
	}
	if elapsed := time.Since(start); elapsed < retry {
		t.Errorf("gave up after %s, want at least %s", elapsed, retry)
	}
}

// A caller's connection stays the caller's to close.
func TestCloseLeavesCallerConnOpen(t *testing.T) {
	conn := sessionBus(t)
	c, err := NewClient(Options{Conn: conn})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if !conn.Connected() {
		t.Error("Close closed the caller's connection")
	}
}
