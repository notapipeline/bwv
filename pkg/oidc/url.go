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

// Package oidc is bwv's silent browser sign-in: which URLs are sign-ins, the
// names bwv and the browser extension meet under, and the native messaging
// host the extension talks to.
package oidc

import (
	"net"
	"net/url"
	"strings"
)

const (
	// HostBusName is claimed on the session bus by the native messaging host
	// of the browser the extension runs in; the latest browser wins.
	HostBusName = "io.github.notapipeline.Bwv.OIDCHost"
	// HostPath and HostInterface serve Follow.
	HostPath      = "/io/github/notapipeline/Bwv/OIDCHost"
	HostInterface = "io.github.notapipeline.Bwv.OIDCHost"

	// NativeHostName names the native messaging host to the browser.
	NativeHostName = "io.github.notapipeline.bwv"
	// HostLinkName is the name bwv is started as by the browser.
	HostLinkName = "bwv-oidc-host"

	// ChromiumExtensionID is the extension's ID, fixed by the key in its
	// manifest; FirefoxExtensionID is its gecko id.
	ChromiumExtensionID = "dblojiiidgkdmkiocedegkaldlcldbfi"
	FirefoxExtensionID  = "bwv-oidc@notapipeline"

	// CommandVar names, for attribution, the command a sign-in is for.
	CommandVar = "BWV_OIDC_COMMAND"
)

// OpenerNames are the names tools look a browser opener up by; bwv started as
// any of them is the opener.
var OpenerNames = []string{"xdg-open", "x-www-browser", "www-browser"}

// IsLoginURL reports whether raw is an absolute http(s) URL a command opens to
// sign in: one on a loopback host, or one whose redirect_uri is.
func IsLoginURL(raw string) bool {
	u, ok := webURL(raw)
	if !ok {
		return false
	}
	if loopback(u.Hostname()) {
		return true
	}
	redirect, ok := webURL(u.Query().Get("redirect_uri"))
	return ok && loopback(redirect.Hostname())
}

// webURL parses raw as an absolute http or https URL with a host.
func webURL(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, false
	}
	return u, true
}

// loopback reports whether host is localhost, 127.0.0.0/8 or ::1.
func loopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Redact is raw as scheme, host and path only: the query and fragment of a
// sign-in can carry codes and state, and are never logged.
func Redact(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "(unparsable URL)"
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String()
}
