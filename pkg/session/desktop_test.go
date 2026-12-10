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
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/notapipeline/bwv/v2/pkg/oidc"
)

// These stand-ins answer on a test connection's own unique name, so the tests
// never reach the user's real notification server, portal or browser.

type notifyCall struct {
	app, icon, summary, body string
	replaces                 uint32
	actions                  []string
	hints                    map[string]dbus.Variant
	expire                   int32
}

func standInDesktop(t *testing.T) (busDesktop, chan notifyCall, chan uint32, chan string) {
	t.Helper()
	var (
		server  = sessionBus(t)
		client  = sessionBus(t)
		notifys = make(chan notifyCall, 4)
		closes  = make(chan uint32, 4)
		opens   = make(chan string, 4)
	)
	notifications := map[string]any{
		"Notify": func(app string, replaces uint32, icon, summary, body string, actions []string, hints map[string]dbus.Variant, expire int32) (uint32, *dbus.Error) {
			notifys <- notifyCall{app, icon, summary, body, replaces, actions, hints, expire}
			return 7, nil
		},
		"CloseNotification": func(id uint32) *dbus.Error {
			closes <- id
			return nil
		},
	}
	if err := server.ExportMethodTable(notifications, notificationsPath, notificationsInterface); err != nil {
		t.Fatal(err)
	}
	portal := map[string]any{
		"OpenURI": func(parent, uri string, options map[string]dbus.Variant) (dbus.ObjectPath, *dbus.Error) {
			if parent != "" || len(options) != 0 {
				return "", dbus.MakeFailedError(errors.New("unexpected parent or options"))
			}
			opens <- uri
			return "/org/freedesktop/portal/desktop/request/1_1/t", nil
		},
	}
	if err := server.ExportMethodTable(portal, portalPath, "org.freedesktop.portal.OpenURI"); err != nil {
		t.Fatal(err)
	}
	name := server.Names()[0]
	return busDesktop{client.Object(name, notificationsPath), client.Object(name, portalPath)}, notifys, closes, opens
}

func TestBusDesktopNotify(t *testing.T) {
	d, notifys, _, _ := standInDesktop(t)

	id, err := d.Notify(notice{summary: "Signed in silently", body: caller, urgency: urgencyLow, transient: true, expire: 5000})
	if err != nil || id != 7 {
		t.Fatalf("Notify() = %d, %v", id, err)
	}
	c := <-notifys
	if c.app != "bwv" || c.summary != "Signed in silently" || c.body != caller || c.expire != 5000 || len(c.actions) != 0 {
		t.Errorf("Notify sent %+v", c)
	}
	for hint, want := range map[string]any{"urgency": urgencyLow, "transient": true, "suppress-sound": true, "desktop-entry": DesktopEntry} {
		if v, ok := c.hints[hint]; !ok || v.Value() != want {
			t.Errorf("hint %s = %v, want %v", hint, v, want)
		}
	}

	if _, err := d.Notify(notice{summary: "Sign-in needs you", urgency: urgencyNormal, expire: -1, actions: []string{openAction, "Open in browser"}}); err != nil {
		t.Fatal(err)
	}
	c = <-notifys
	if _, ok := c.hints["transient"]; ok || c.hints["urgency"].Value() != urgencyNormal || c.hints["desktop-entry"].Value() != "bwv" ||
		!slices.Equal(c.actions, []string{openAction, "Open in browser"}) {
		t.Errorf("Notify sent %+v", c)
	}
}

func TestBusDesktopEscapesTheBody(t *testing.T) {
	d, notifys, _, _ := standInDesktop(t)
	if _, err := d.Notify(notice{summary: "Sign-in needs you", body: `<a href="x">tsh</a> & co`}); err != nil {
		t.Fatal(err)
	}
	if c := <-notifys; c.body != `&lt;a href="x"&gt;tsh&lt;/a&gt; &amp; co` {
		t.Errorf("body sent as %q; a process name must not become markup", c.body)
	}
}

func TestBusDesktopCloseAndOpen(t *testing.T) {
	d, _, closes, opens := standInDesktop(t)
	if err := d.Close(7); err != nil {
		t.Fatal(err)
	}
	if id := <-closes; id != 7 {
		t.Errorf("CloseNotification(%d), want 7", id)
	}
	if err := d.OpenURI(signInURL); err != nil {
		t.Fatal(err)
	}
	if uri := <-opens; uri != signInURL {
		t.Errorf("OpenURI(%q), want %q", uri, signInURL)
	}
}

func TestBusHostFollow(t *testing.T) {
	var (
		server = sessionBus(t)
		client = sessionBus(t)
	)
	follow := func(url string) (bool, string, *dbus.Error) {
		switch {
		case strings.HasSuffix(url, "/slow"):
			time.Sleep(time.Second)
		case strings.HasSuffix(url, "/gone"):
			return false, "", dbus.MakeFailedError(oidc.ErrBrowserGone)
		}
		return false, "https://github.com/login", nil
	}
	if err := server.ExportMethodTable(map[string]any{"Follow": follow}, oidc.HostPath, oidc.HostInterface); err != nil {
		t.Fatal(err)
	}
	h := busHost{client.Object(server.Names()[0], oidc.HostPath)}
	ctx := context.Background()

	if ok, detail, err := h.Follow(ctx, signInURL); err != nil || ok || detail != "https://github.com/login" {
		t.Errorf("Follow() = %v, %q, %v", ok, detail, err)
	}
	if _, _, err := h.Follow(ctx, "http://127.0.0.1/gone"); err == nil || !strings.Contains(err.Error(), oidc.ErrBrowserGone.Error()) {
		t.Errorf("Follow() of a failing host error = %v, want the host's reason", err)
	}
	short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	if _, _, err := h.Follow(short, "http://127.0.0.1/slow"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Follow() past its deadline error = %v, want context.DeadlineExceeded", err)
	}

	nobody := busHost{client.Object("io.github.notapipeline.Bwv.OIDCHostTest.Nobody", oidc.HostPath)}
	if _, _, err := nobody.Follow(ctx, signInURL); !errors.Is(err, errNoHost) {
		t.Errorf("Follow() with no host on the bus error = %v, want errNoHost", err)
	}
}

// TestWatchOpensOnTheNotificationsAction sends ActionInvoked to the watching
// connection alone: broadcast, it would reach every application on the bus.
func TestWatchOpensOnTheNotificationsAction(t *testing.T) {
	var (
		watcher = sessionBus(t)
		server  = sessionBus(t)
		desktop = newFakeDesktop()
	)
	l := newLogins(fakeVault{"locked": true}, fakeHost{follow: signedIn}, desktop)
	if err := l.watch(watcher); err != nil {
		t.Fatal(err)
	}
	l.run(signInURL, caller)
	n := desktop.notice(t)

	msg := &dbus.Message{
		Type: dbus.TypeSignal,
		Headers: map[dbus.HeaderField]dbus.Variant{
			dbus.FieldPath:        dbus.MakeVariant(notificationsPath),
			dbus.FieldInterface:   dbus.MakeVariant(notificationsInterface),
			dbus.FieldMember:      dbus.MakeVariant("ActionInvoked"),
			dbus.FieldDestination: dbus.MakeVariant(watcher.Names()[0]),
			dbus.FieldSignature:   dbus.MakeVariant(dbus.SignatureOf(uint32(0), "")),
		},
		Body: []any{n.id, openAction},
	}
	if call := server.Send(msg, nil); call.Err != nil {
		t.Fatal(call.Err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, opened := desktop.state(); slices.Equal(opened, []string{signInURL}) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the action did not open the sign-in")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
