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
	"strings"

	"github.com/godbus/dbus/v5"
	"github.com/notapipeline/bwv/v2/pkg/oidc"
)

const (
	notificationsName      = "org.freedesktop.Notifications"
	notificationsPath      = dbus.ObjectPath("/org/freedesktop/Notifications")
	notificationsInterface = "org.freedesktop.Notifications"

	portalName = "org.freedesktop.portal.Desktop"
	portalPath = dbus.ObjectPath("/org/freedesktop/portal/desktop")

	urgencyLow    byte = 0
	urgencyNormal byte = 1

	// DesktopEntry names bwv.desktop, which every notification names in its
	// desktop-entry hint. A notification server can then file notifications
	// under bwv: Plasma keeps them in its history only for an application
	// whose desktop entry it can find.
	DesktopEntry = "bwv"
)

// notice is a desktop notification; id is set once it is shown.
type notice struct {
	id        uint32
	summary   string
	body      string
	urgency   byte
	transient bool
	// expire is in milliseconds; -1 leaves it to the notification server.
	expire  int32
	actions []string
}

// bodyEscaper keeps a body - which names processes, and so can hold anything
// - from being read as markup by servers that support it.
var bodyEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

// busDesktop reaches the notification server and the desktop portal on the
// session bus.
type busDesktop struct {
	notifications dbus.BusObject
	portal        dbus.BusObject
}

func newBusDesktop(conn *dbus.Conn) busDesktop {
	return busDesktop{conn.Object(notificationsName, notificationsPath), conn.Object(portalName, portalPath)}
}

func (d busDesktop) Notify(n notice) (uint32, error) {
	hints := map[string]dbus.Variant{
		"urgency":        dbus.MakeVariant(n.urgency),
		"suppress-sound": dbus.MakeVariant(true),
		"desktop-entry":  dbus.MakeVariant(DesktopEntry),
	}
	if n.transient {
		hints["transient"] = dbus.MakeVariant(true)
	}
	actions := n.actions
	if actions == nil {
		actions = []string{}
	}
	var id uint32
	err := d.notifications.Call(notificationsInterface+".Notify", 0,
		"bwv", uint32(0), "", n.summary, bodyEscaper.Replace(n.body), actions, hints, n.expire).Store(&id)
	return id, err
}

func (d busDesktop) Close(id uint32) error {
	return d.notifications.Call(notificationsInterface+".CloseNotification", 0, id).Err
}

// OpenURI has the desktop portal open url in the user's default browser.
func (d busDesktop) OpenURI(url string) error {
	return d.portal.Call("org.freedesktop.portal.OpenURI.OpenURI", 0, "", url, map[string]dbus.Variant{}).Err
}

// busHost reaches the native messaging host of the browser the extension
// runs in.
type busHost struct{ obj dbus.BusObject }

func newBusHost(conn *dbus.Conn) busHost {
	return busHost{conn.Object(oidc.HostBusName, oidc.HostPath)}
}

func (h busHost) Follow(ctx context.Context, url string) (bool, string, error) {
	var (
		ok      bool
		detail  string
		dbusErr dbus.Error
	)
	err := h.obj.CallWithContext(ctx, oidc.HostInterface+".Follow", dbus.FlagNoAutoStart, url).Store(&ok, &detail)
	switch {
	case err == nil:
		return ok, detail, nil
	case errors.As(err, &dbusErr) && (dbusErr.Name == "org.freedesktop.DBus.Error.ServiceUnknown" ||
		dbusErr.Name == "org.freedesktop.DBus.Error.NameHasNoOwner"):
		return false, "", errNoHost
	case ctx.Err() != nil:
		return false, "", ctx.Err()
	}
	return false, "", fmt.Errorf("browser extension: %w", err)
}
