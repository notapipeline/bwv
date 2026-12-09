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
package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/introspect"
	"github.com/google/uuid"
)

// FollowTimeout bounds a Follow called over the bus. The daemon gives up at
// 25s and the extension at 20s; this only stops an unanswered follow staying
// pending for ever.
const FollowTimeout = 30 * time.Second

// ErrBrowserGone is a Follow on a host whose browser has closed its stdin.
var ErrBrowserGone = errors.New("the browser closed the extension's connection")

// errNotSignIn is a Follow of a URL that is not a sign-in.
var errNotSignIn = errors.New("not a sign-in URL")

type result struct {
	ok     bool
	detail string
}

// Host is the native messaging host: it passes Follow calls to the extension
// on out, as follow messages, and their results back from Serve.
type Host struct {
	logf func(format string, args ...any)
	gone chan struct{}

	// wmu keeps messages on out whole; mu guards pending, apart from it so a
	// browser slow to read never holds up results.
	wmu     sync.Mutex
	out     io.Writer
	mu      sync.Mutex
	pending map[string]chan result
}

// NewHost returns a host writing its messages, and nothing else, to out - the
// browser's end of stdout - and everything it has to say to logf.
func NewHost(out io.Writer, logf func(format string, args ...any)) *Host {
	return &Host{logf: logf, out: out, pending: make(map[string]chan result), gone: make(chan struct{})}
}

// Serve reads the extension's messages from in - stdin - until it closes,
// then fails every Follow still waiting. A broken frame ends it with an error.
func (h *Host) Serve(in io.Reader) error {
	defer close(h.gone)
	for {
		body, err := readMessage(in)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("could not read from the browser: %w", err)
		}
		h.receive(body)
	}
}

// receive handles one message from the extension.
func (h *Host) receive(body []byte) {
	var m incoming
	if err := json.Unmarshal(body, &m); err != nil {
		h.logf("message from the extension is not JSON: %v", err)
		return
	}
	switch m.Type {
	case "hello":
		h.logf("extension connected, version %s", m.Version)
	case "result":
		h.mu.Lock()
		ch, ok := h.pending[m.ID]
		delete(h.pending, m.ID)
		h.mu.Unlock()
		if !ok {
			h.logf("result for %q, which nothing is waiting for", m.ID)
			return
		}
		ch <- result{m.OK, m.Detail}
	default:
		h.logf("unknown message type %q from the extension", m.Type)
	}
}

// Follow asks the extension to follow url, the sign-in a command opened, and
// waits for whether that signed in, until ctx ends or the browser leaves.
// detail says what needs the user when it did not.
func (h *Host) Follow(ctx context.Context, url string) (bool, string, error) {
	if !IsLoginURL(url) {
		return false, "", errNotSignIn
	}
	select {
	case <-h.gone:
		return false, "", ErrBrowserGone
	default:
	}

	var (
		id = uuid.NewString()
		ch = make(chan result, 1)
	)
	h.mu.Lock()
	h.pending[id] = ch
	h.mu.Unlock()
	h.wmu.Lock()
	err := writeMessage(h.out, followMessage{Type: "follow", ID: id, URL: url})
	h.wmu.Unlock()
	if err != nil {
		h.forget(id)
		return false, "", fmt.Errorf("could not write to the browser: %w", err)
	}

	select {
	case r := <-ch:
		return r.ok, r.detail, nil
	case <-ctx.Done():
		h.forget(id)
		return false, "", ctx.Err()
	case <-h.gone:
		h.forget(id)
		return false, "", ErrBrowserGone
	}
}

func (h *Host) forget(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.pending, id)
}

// follow answers the Follow method.
func (h *Host) follow(url string) (bool, string, *dbus.Error) {
	ctx, cancel := context.WithTimeout(context.Background(), FollowTimeout)
	defer cancel()
	ok, detail, err := h.Follow(ctx, url)
	if err != nil {
		return false, "", dbus.MakeFailedError(err)
	}
	return ok, detail, nil
}

// Export serves Follow on conn at HostPath.
func (h *Host) Export(conn *dbus.Conn) error {
	if err := conn.ExportMethodTable(map[string]any{"Follow": h.follow}, HostPath, HostInterface); err != nil {
		return fmt.Errorf("could not export Follow: %w", err)
	}
	node := &introspect.Node{
		Name: HostPath,
		Interfaces: []introspect.Interface{
			introspect.IntrospectData,
			{
				Name: HostInterface,
				Methods: []introspect.Method{{
					Name: "Follow",
					Args: []introspect.Arg{
						{Name: "url", Type: "s", Direction: "in"},
						{Name: "ok", Type: "b", Direction: "out"},
						{Name: "detail", Type: "s", Direction: "out"},
					},
				}},
			},
		},
	}
	if err := conn.Export(introspect.NewIntrospectable(node), HostPath, "org.freedesktop.DBus.Introspectable"); err != nil {
		return fmt.Errorf("could not export introspection: %w", err)
	}
	return nil
}

// Claim takes name on conn from any host holding it, and lets the next one
// take it in turn: the browser started last wins.
func Claim(conn *dbus.Conn, name string) error {
	reply, err := conn.RequestName(name, dbus.NameFlagAllowReplacement|dbus.NameFlagReplaceExisting)
	if err != nil {
		return fmt.Errorf("could not request %s: %w", name, err)
	}
	if reply != dbus.RequestNameReplyPrimaryOwner && reply != dbus.RequestNameReplyAlreadyOwner {
		return fmt.Errorf("%s is held by a process that will not give it up", name)
	}
	return nil
}
