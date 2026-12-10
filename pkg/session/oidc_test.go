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
	"bytes"
	"context"
	"errors"
	"log"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/notapipeline/bwv/v2/pkg/oidc"
)

const (
	signInURL = "http://127.0.0.1:40123/3f0c9a2e?code=secret-code&state=secret-state"
	caller    = "tsh ← zsh ← yakuake"
	dexURL    = "https://dex.example.org:5556/auth?client_id=kubelogin&redirect_uri=http%3A%2F%2Flocalhost%3A8000&state=secret-state"
	dexChosen = dexURL + "&connector_id=corp-github"
)

func (v fakeVault) OIDC() ([]string, error) {
	if _, locked := v["locked"]; locked {
		return nil, errors.New("the vault is not synced")
	}
	return []string{"kubelogin", "tsh"}, nil
}

func (v fakeVault) ConnectorRules() (oidc.ConnectorRules, error) {
	if _, locked := v["locked"]; locked {
		return nil, errors.New("the vault is not synced")
	}
	r, err := oidc.ParseConnectorRule("dex.*=corp-github")
	if err != nil {
		return nil, err
	}
	return oidc.ConnectorRules{r}, nil
}

// fakeHost answers Follow with follow, once release is closed when it is set.
type fakeHost struct {
	release chan struct{}
	follow  func(ctx context.Context, url string) (bool, string, error)
}

func (h fakeHost) Follow(ctx context.Context, url string) (bool, string, error) {
	if h.release != nil {
		<-h.release
	}
	return h.follow(ctx, url)
}

type fakeDesktop struct {
	mu      sync.Mutex
	notices chan notice
	closed  []uint32
	opened  []string
	nextID  uint32
	err     error
}

func newFakeDesktop() *fakeDesktop { return &fakeDesktop{notices: make(chan notice, 8), nextID: 41} }

func (d *fakeDesktop) Notify(n notice) (uint32, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.err != nil {
		return 0, d.err
	}
	d.nextID++
	n.id = d.nextID
	d.notices <- n
	return d.nextID, nil
}

func (d *fakeDesktop) Close(id uint32) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = append(d.closed, id)
	return nil
}

func (d *fakeDesktop) OpenURI(url string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.opened = append(d.opened, url)
	return nil
}

func (d *fakeDesktop) state() (closed []uint32, opened []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.closed), slices.Clone(d.opened)
}

func (d *fakeDesktop) notice(t *testing.T) notice {
	t.Helper()
	select {
	case n := <-d.notices:
		return n
	case <-time.After(5 * time.Second):
		t.Fatal("no notification")
	}
	return notice{}
}

func captureLog(t *testing.T) *syncBuffer {
	t.Helper()
	var b syncBuffer
	orig := log.Writer()
	log.SetOutput(&b)
	t.Cleanup(func() { log.SetOutput(orig) })
	return &b
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// loginService is a service on the bus whose sign-ins go to host and desktop.
func loginService(t *testing.T, vault fakeVault, h host, d desktop) dbus.BusObject {
	t.Helper()
	var (
		conn   = sessionBus(t)
		client = sessionBus(t)
	)
	if _, err := newService(conn, vault, &fakeManager{}, newLogins(vault, h, d), DefaultTarget); err != nil {
		t.Fatal(err)
	}
	return client.Object(conn.Names()[0], ObjectPath)
}

func signedIn(context.Context, string) (bool, string, error) { return true, "", nil }

func TestOIDCListsTheCommands(t *testing.T) {
	obj := loginService(t, fakeVault{}, fakeHost{follow: signedIn}, newFakeDesktop())
	var commands []string
	if err := obj.Call(Interface+".OIDC", 0).Store(&commands); err != nil {
		t.Fatal(err)
	}
	if want := []string{"kubelogin", "tsh"}; !slices.Equal(commands, want) {
		t.Errorf("OIDC() = %q, want %q", commands, want)
	}

	obj = loginService(t, fakeVault{"locked": true}, fakeHost{follow: signedIn}, newFakeDesktop())
	var dbusErr dbus.Error
	if err := obj.Call(Interface+".OIDC", 0).Err; !errors.As(err, &dbusErr) || dbusErr.Name != ErrFailed {
		t.Errorf("OIDC() on a locked vault error = %v, want %s", err, ErrFailed)
	}
}

func TestLoginReturnsAtOnceAndAnnouncesTheSilentSignIn(t *testing.T) {
	logs := captureLog(t)
	var (
		release = make(chan struct{})
		desktop = newFakeDesktop()
		got     = make(chan string, 1)
	)
	obj := loginService(t, fakeVault{}, fakeHost{release: release, follow: func(_ context.Context, url string) (bool, string, error) {
		got <- url
		return true, "", nil
	}}, desktop)

	// The host has not answered: Login must not wait for it.
	if err := obj.Call(Interface+".Login", 0, signInURL, caller).Err; err != nil {
		t.Fatalf("Login() error = %v", err)
	}
	close(release)

	n := desktop.notice(t)
	if <-got != signInURL {
		t.Errorf("host was not asked to follow the URL Login was given")
	}
	if n.summary != "Signed in silently" || n.body != caller || n.urgency != urgencyLow || !n.transient || len(n.actions) != 0 || n.expire != 5000 {
		t.Errorf("silent sign-in announced as %+v", n)
	}
	time.Sleep(20 * time.Millisecond)
	if l := logs.String(); !strings.Contains(l, caller) || !strings.Contains(l, "http://127.0.0.1:40123/3f0c9a2e") || strings.Contains(l, "secret") {
		t.Errorf("journal line %q must carry the caller and the URL without its query", l)
	}
}

func TestLoginRefusesWhatIsNotASignIn(t *testing.T) {
	desktop := newFakeDesktop()
	obj := loginService(t, fakeVault{}, fakeHost{follow: signedIn}, desktop)
	var dbusErr dbus.Error
	if err := obj.Call(Interface+".Login", 0, "https://bank.example.com/", caller).Err; !errors.As(err, &dbusErr) || dbusErr.Name != ErrFailed {
		t.Errorf("Login() of a URL that is not a sign-in error = %v, want %s", err, ErrFailed)
	}
}

func TestLoginFallsBackToTheUser(t *testing.T) {
	for _, tt := range []struct {
		name   string
		vault  fakeVault
		follow func(context.Context, string) (bool, string, error)
		reason string
	}{
		{"locked", fakeVault{"locked": true}, signedIn, "vault locked"},
		{"no host", fakeVault{}, func(context.Context, string) (bool, string, error) { return false, "", errNoHost }, "browser extension not connected"},
		{"needs the user", fakeVault{}, func(context.Context, string) (bool, string, error) {
			return false, "https://github.com/login", nil
		}, "https://github.com/login"},
		{"timeout", fakeVault{}, func(ctx context.Context, _ string) (bool, string, error) {
			<-ctx.Done()
			return false, "", ctx.Err()
		}, "did not answer in time"},
		{"host failed", fakeVault{}, func(context.Context, string) (bool, string, error) {
			return false, "", errors.New("the browser closed the extension's connection")
		}, "the browser closed the extension's connection"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			desktop := newFakeDesktop()
			s := &Service{logins: newLogins(tt.vault, fakeHost{follow: tt.follow}, desktop)}
			s.logins.timeout = 50 * time.Millisecond
			if err := s.login(signInURL, caller); err != nil {
				t.Fatalf("login() error = %v", err)
			}
			n := desktop.notice(t)
			if n.summary != "Sign-in needs you" || n.urgency != urgencyNormal || n.transient ||
				!strings.Contains(n.body, tt.reason) || !strings.Contains(n.body, caller) ||
				!slices.Equal(n.actions, []string{openAction, "Open in browser"}) {
				t.Errorf("fallback announced as %+v, want reason %q", n, tt.reason)
			}
			if _, opened := desktop.state(); len(opened) != 0 {
				t.Errorf("fallback opened %q before the user asked", opened)
			}
		})
	}
}

// fallback runs a login that needs the user and returns its notification.
func fallback(t *testing.T, desktop *fakeDesktop) (*logins, notice) {
	t.Helper()
	l := newLogins(fakeVault{"locked": true}, fakeHost{follow: signedIn}, desktop)
	l.run(signInURL, caller)
	return l, desktop.notice(t)
}

func TestOpenInBrowserOpensThePendingURLOnce(t *testing.T) {
	desktop := newFakeDesktop()
	l, n := fallback(t, desktop)

	l.signal(&dbus.Signal{Path: notificationsPath, Name: notificationsInterface + ".ActionInvoked", Body: []any{n.id + 100, openAction}})
	l.signal(&dbus.Signal{Path: notificationsPath, Name: notificationsInterface + ".ActionInvoked", Body: []any{n.id, "other"}})
	if _, opened := desktop.state(); len(opened) != 0 {
		t.Fatalf("opened %q on someone else's action", opened)
	}
	l.signal(&dbus.Signal{Path: notificationsPath, Name: notificationsInterface + ".ActionInvoked", Body: []any{n.id, openAction}})
	l.signal(&dbus.Signal{Path: notificationsPath, Name: notificationsInterface + ".ActionInvoked", Body: []any{n.id, openAction}})
	if _, opened := desktop.state(); !slices.Equal(opened, []string{signInURL}) {
		t.Errorf("opened %q, want the sign-in once", opened)
	}
}

// A notification dismissed, closed or gone for no stated reason forgets its
// URL; one that only expired may still be in the server's history, and keeps
// it until the deadline.
func TestAClosedNotificationForgetsItsURL(t *testing.T) {
	for reason, keeps := range map[uint32]bool{closedExpired: true, 2: false, 3: false, 4: false} {
		desktop := newFakeDesktop()
		l, n := fallback(t, desktop)
		l.signal(&dbus.Signal{Path: notificationsPath, Name: notificationsInterface + ".NotificationClosed", Body: []any{n.id, reason}})
		l.signal(&dbus.Signal{Path: notificationsPath, Name: notificationsInterface + ".ActionInvoked", Body: []any{n.id, openAction}})
		_, opened := desktop.state()
		if keeps && !slices.Equal(opened, []string{signInURL}) {
			t.Errorf("closed with reason %d: opened %q, want the sign-in still open from history", reason, opened)
		}
		if !keeps && len(opened) != 0 {
			t.Errorf("closed with reason %d: opened %q after the notification closed", reason, opened)
		}
	}
}

func TestAPendingURLExpires(t *testing.T) {
	desktop := newFakeDesktop()
	l := newLogins(fakeVault{"locked": true}, fakeHost{follow: signedIn}, desktop)
	l.ttl = 20 * time.Millisecond
	l.run(signInURL, caller)
	n := desktop.notice(t)
	// Expired from view, it stays in history until the deadline closes it.
	l.signal(&dbus.Signal{Path: notificationsPath, Name: notificationsInterface + ".NotificationClosed", Body: []any{n.id, closedExpired}})

	deadline := time.Now().Add(5 * time.Second)
	for {
		if closed, _ := desktop.state(); slices.Equal(closed, []uint32{n.id}) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("an expired notification was not closed")
		}
		time.Sleep(5 * time.Millisecond)
	}
	l.signal(&dbus.Signal{Path: notificationsPath, Name: notificationsInterface + ".ActionInvoked", Body: []any{n.id, openAction}})
	if _, opened := desktop.state(); len(opened) != 0 {
		t.Errorf("opened %q after the URL expired", opened)
	}
}

func TestAFailedNotificationIsLogged(t *testing.T) {
	logs := captureLog(t)
	desktop := newFakeDesktop()
	desktop.err = errors.New("no notification server")
	newLogins(fakeVault{"locked": true}, fakeHost{follow: signedIn}, desktop).run(signInURL, caller)
	if l := logs.String(); !strings.Contains(l, "no notification server") || strings.Contains(l, "secret") {
		t.Errorf("log %q must say the notification failed, without the URL's query", l)
	}
}

func TestLoginChoosesTheDexConnectorForTheHost(t *testing.T) {
	logs := captureLog(t)
	var (
		desktop = newFakeDesktop()
		got     = make(chan string, 1)
	)
	s := &Service{logins: newLogins(fakeVault{}, fakeHost{follow: func(_ context.Context, url string) (bool, string, error) {
		got <- url
		return true, "", nil
	}}, desktop)}
	if err := s.login(dexURL, caller); err != nil {
		t.Fatalf("login() error = %v", err)
	}
	desktop.notice(t)
	if u := <-got; u != dexChosen {
		t.Errorf("host was asked to follow %q, want %q", u, dexChosen)
	}
	time.Sleep(20 * time.Millisecond)
	if l := logs.String(); !strings.Contains(l, "corp-github") || strings.Contains(l, "secret") || strings.Contains(l, "connector_id") {
		t.Errorf("journal %q must name the connector, without the URL's query", l)
	}
}

func TestLoginFallsBackWithTheChosenConnector(t *testing.T) {
	desktop := newFakeDesktop()
	l := newLogins(fakeVault{}, fakeHost{follow: func(context.Context, string) (bool, string, error) {
		return false, "https://github.com/login", nil
	}}, desktop)
	l.run(dexURL, caller)
	n := desktop.notice(t)
	l.signal(&dbus.Signal{Path: notificationsPath, Name: notificationsInterface + ".ActionInvoked", Body: []any{n.id, openAction}})
	if _, opened := desktop.state(); !slices.Equal(opened, []string{dexChosen}) {
		t.Errorf("opened %q, want %q", opened, dexChosen)
	}
}

func TestLoginOnALockedVaultFallsBackWithTheURLAsGiven(t *testing.T) {
	desktop := newFakeDesktop()
	l := newLogins(fakeVault{"locked": true}, fakeHost{follow: signedIn}, desktop)
	l.run(dexURL, caller)
	n := desktop.notice(t)
	l.signal(&dbus.Signal{Path: notificationsPath, Name: notificationsInterface + ".ActionInvoked", Body: []any{n.id, openAction}})
	if _, opened := desktop.state(); !slices.Equal(opened, []string{dexURL}) {
		t.Errorf("opened %q, want the unmodified %q", opened, dexURL)
	}
}
