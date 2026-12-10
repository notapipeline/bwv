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
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/notapipeline/bwv/v2/pkg/oidc"
)

const (
	// loginTimeout bounds the browser extension's Follow.
	loginTimeout = 25 * time.Second
	// pendingTTL is how long "Open in browser" stays good for.
	pendingTTL = 10 * time.Minute
	// openAction is the key of the fallback's one action.
	openAction = "open"
	// closedExpired is NotificationClosed's reason for a notification that
	// expired. Plasma keeps such a notification in its history, where its
	// action still works.
	closedExpired uint32 = 1
)

// errNoHost means no browser extension's host is on the bus.
var errNoHost = errors.New("browser extension not connected")

// oidcVault answers OIDC, and chooses Dex connectors for sign-ins.
type oidcVault interface {
	// OIDC is the commands the vault's oidc fields name; it fails while the
	// vault is locked.
	OIDC() ([]string, error)
	// ConnectorRules are the rules the vault's oidc-connector fields give;
	// it fails while the vault is locked.
	ConnectorRules() (oidc.ConnectorRules, error)
}

// host is the browser extension's native messaging host.
type host interface {
	// Follow has the extension follow url in the user's browser profile, and
	// says whether that signed in or, in detail, what needs the user.
	Follow(ctx context.Context, url string) (ok bool, detail string, err error)
}

// desktop is what a sign-in asks of the user's desktop.
type desktop interface {
	Notify(n notice) (uint32, error)
	Close(id uint32) error
	OpenURI(url string) error
}

// logins completes the sign-ins commands open, silently through the browser
// extension when it can and through the user when it cannot. It keeps each
// sign-in that needs the user by its notification until that is dismissed or
// closed, or the deadline passes.
type logins struct {
	vault   oidcVault
	host    host
	desktop desktop
	timeout time.Duration
	ttl     time.Duration

	mu      sync.Mutex
	pending map[uint32]string
}

func newLogins(vault oidcVault, h host, d desktop) *logins {
	return &logins{vault: vault, host: h, desktop: d, timeout: loginTimeout, ttl: pendingTTL, pending: make(map[uint32]string)}
}

// oidcCommands answers the OIDC method.
func (s *Service) oidcCommands() ([]string, *dbus.Error) {
	commands, err := s.vault.OIDC()
	if err != nil {
		return nil, dbus.NewError(ErrFailed, []any{err.Error()})
	}
	if commands == nil {
		commands = []string{}
	}
	return commands, nil
}

// login answers the Login method: it takes the sign-in url that caller - the
// process chain that opened it - asked for, and returns before the sign-in is
// done.
func (s *Service) login(url, caller string) *dbus.Error {
	if s.logins == nil {
		return dbus.NewError(ErrFailed, []any{"silent sign-in is not set up"})
	}
	if !oidc.IsLoginURL(url) {
		return dbus.NewError(ErrFailed, []any{"not a sign-in URL"})
	}
	go s.logins.run(url, caller)
	return nil
}

// run signs in silently, or hands the sign-in to the user saying why not.
// A sign-in to a Dex whose host a connector rule matches has the rule's
// connector chosen, so Dex does not show its chooser, whichever way it goes.
func (l *logins) run(url, caller string) {
	rules, err := l.vault.ConnectorRules()
	if err != nil {
		l.fallback(url, caller, "vault locked")
		return
	}
	if chosen, connector, ok := rules.Apply(url); ok {
		url = chosen
		log.Printf("[OIDC] sign-in for %s chooses Dex connector %s: %s", caller, connector, oidc.Redact(url))
	}

	ctx, cancel := context.WithTimeout(context.Background(), l.timeout)
	ok, detail, err := l.host.Follow(ctx, url)
	cancel()
	switch {
	case errors.Is(err, errNoHost):
		l.fallback(url, caller, errNoHost.Error())
	case errors.Is(err, context.DeadlineExceeded):
		l.fallback(url, caller, "the browser extension did not answer in time")
	case err != nil:
		l.fallback(url, caller, err.Error())
	case !ok:
		l.fallback(url, caller, detail)
	default:
		log.Printf("[OIDC] signed in silently for %s: %s", caller, oidc.Redact(url))
		if _, err := l.desktop.Notify(notice{
			summary: "Signed in silently", body: caller,
			urgency: urgencyLow, transient: true, expire: 5000,
		}); err != nil {
			log.Printf("[ERROR] could not announce the silent sign-in for %s: %v", caller, err)
		}
	}
}

// fallback asks the user to sign in, opening url only if they choose to.
func (l *logins) fallback(url, caller, reason string) {
	log.Printf("[OIDC] sign-in for %s needs the user (%s): %s", caller, reason, oidc.Redact(url))
	id, err := l.desktop.Notify(notice{
		summary: "Sign-in needs you", body: fmt.Sprintf("%s\n%s", reason, caller),
		urgency: urgencyNormal, expire: -1,
		actions: []string{openAction, "Open in browser"},
	})
	if err != nil {
		log.Printf("[ERROR] could not ask the user to sign in for %s: %v", caller, err)
		return
	}

	l.mu.Lock()
	l.pending[id] = url
	l.mu.Unlock()
	time.AfterFunc(l.ttl, func() {
		if _, ok := l.take(id); !ok {
			return
		}
		if err := l.desktop.Close(id); err != nil {
			log.Printf("[ERROR] could not close expired notification %d: %v", id, err)
		}
	})
}

// take removes and returns the url pending on notification id.
func (l *logins) take(id uint32) (string, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	url, ok := l.pending[id]
	delete(l.pending, id)
	return url, ok
}

// signal handles the notification server's ActionInvoked and
// NotificationClosed for the notifications sign-ins are pending on.
func (l *logins) signal(sig *dbus.Signal) {
	if sig.Path != notificationsPath || len(sig.Body) < 2 {
		return
	}
	id, ok := sig.Body[0].(uint32)
	if !ok {
		return
	}
	switch sig.Name {
	case notificationsInterface + ".ActionInvoked":
		if key, _ := sig.Body[1].(string); key != openAction {
			return
		}
		url, ok := l.take(id)
		if !ok {
			return
		}
		if err := l.desktop.OpenURI(url); err != nil {
			log.Printf("[ERROR] could not open the sign-in in the browser: %v", err)
		}
	case notificationsInterface + ".NotificationClosed":
		// An expired notification keeps its URL until the deadline, which
		// closes it; dismissed, closed or undefined, it is gone.
		if reason, _ := sig.Body[1].(uint32); reason != closedExpired {
			l.take(id)
		}
	}
}

// watch passes the notification server's signals on conn to signal.
func (l *logins) watch(conn *dbus.Conn) error {
	if err := conn.AddMatchSignal(dbus.WithMatchInterface(notificationsInterface), dbus.WithMatchObjectPath(notificationsPath)); err != nil {
		return fmt.Errorf("could not watch notifications: %w", err)
	}
	signals := make(chan *dbus.Signal, 16)
	conn.Signal(signals)
	go func() {
		for sig := range signals {
			l.signal(sig)
		}
	}()
	return nil
}
