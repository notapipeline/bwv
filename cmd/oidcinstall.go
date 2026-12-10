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
package cmd

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/notapipeline/bwv/v2/pkg/links"
	"github.com/notapipeline/bwv/v2/pkg/oidc"
)

// browserFamily is which manifest form a browser reads.
type browserFamily int

const (
	chromium browserFamily = iota
	firefox
)

func (f browserFamily) String() string {
	return [...]string{"chromium", "firefox"}[f]
}

// nativeHosts maps a browser's desktop file id to its family and its
// NativeMessagingHosts directory: under $XDG_CONFIG_HOME for the Chromium
// family, under the home directory for Firefox. Browsers keep these paths
// fixed and publish them nowhere bwv can ask. Sandboxed (Flatpak, Snap)
// browsers cannot start bwv, and are not listed.
var nativeHosts = map[string]struct {
	family browserFamily
	dir    string
}{
	"brave-browser.desktop":          {chromium, "BraveSoftware/Brave-Browser"},
	"brave-browser-beta.desktop":     {chromium, "BraveSoftware/Brave-Browser-Beta"},
	"brave-browser-nightly.desktop":  {chromium, "BraveSoftware/Brave-Browser-Nightly"},
	"google-chrome.desktop":          {chromium, "google-chrome"},
	"google-chrome-beta.desktop":     {chromium, "google-chrome-beta"},
	"google-chrome-unstable.desktop": {chromium, "google-chrome-unstable"},
	"chromium-browser.desktop":       {chromium, "chromium"},
	"chromium.desktop":               {chromium, "chromium"},
	"microsoft-edge.desktop":         {chromium, "microsoft-edge"},
	"vivaldi-stable.desktop":         {chromium, "vivaldi"},
	"firefox.desktop":                {firefox, ".mozilla/native-messaging-hosts"},
	"org.mozilla.firefox.desktop":    {firefox, ".mozilla/native-messaging-hosts"},
}

// xdgDirs are the XDG base directories and current desktops.
type xdgDirs struct {
	configHome string
	configDirs []string
	dataHome   string
	dataDirs   []string
	desktops   []string
}

// xdgFromEnv reads the XDG base directories from the environment, with the
// specification's defaults under home. Relative paths are ignored, as the
// specification requires.
func xdgFromEnv(home string) xdgDirs {
	dir := func(name, def string) string {
		if d := os.Getenv(name); filepath.IsAbs(d) {
			return d
		}
		return def
	}
	dirs := func(name, def string) []string {
		var out []string
		for _, d := range filepath.SplitList(os.Getenv(name)) {
			if filepath.IsAbs(d) {
				out = append(out, d)
			}
		}
		if len(out) == 0 {
			return filepath.SplitList(def)
		}
		return out
	}
	var desktops []string
	for _, d := range strings.Split(os.Getenv("XDG_CURRENT_DESKTOP"), ":") {
		if d != "" {
			desktops = append(desktops, strings.ToLower(d))
		}
	}
	return xdgDirs{
		configHome: dir("XDG_CONFIG_HOME", filepath.Join(home, ".config")),
		configDirs: dirs("XDG_CONFIG_DIRS", "/etc/xdg"),
		dataHome:   dir("XDG_DATA_HOME", filepath.Join(home, ".local", "share")),
		dataDirs:   dirs("XDG_DATA_DIRS", "/usr/local/share:/usr/share"),
		desktops:   desktops,
	}
}

// mimeAppsLists are the mimeapps.list files in the order the XDG MIME
// Applications Associations specification consults them.
func (x xdgDirs) mimeAppsLists() []string {
	var lists []string
	add := func(dir string) {
		for _, d := range x.desktops {
			lists = append(lists, filepath.Join(dir, d+"-mimeapps.list"))
		}
		lists = append(lists, filepath.Join(dir, "mimeapps.list"))
	}
	add(x.configHome)
	for _, d := range x.configDirs {
		add(d)
	}
	add(filepath.Join(x.dataHome, "applications"))
	for _, d := range x.dataDirs {
		add(filepath.Join(d, "applications"))
	}
	return lists
}

// installed reports whether the desktop file id is in an applications
// directory.
func (x xdgDirs) installed(id string) bool {
	for _, d := range append([]string{x.dataHome}, x.dataDirs...) {
		if _, err := os.Stat(filepath.Join(d, "applications", id)); err == nil {
			return true
		}
	}
	return false
}

// defaultBrowser is the desktop file id of the user's default https handler:
// the first installed entry of the first list that names one.
func defaultBrowser(x xdgDirs) (string, error) {
	for _, list := range x.mimeAppsLists() {
		ids, err := defaultsFor(list, "x-scheme-handler/https")
		if err != nil {
			return "", err
		}
		for _, id := range ids {
			if x.installed(id) {
				return id, nil
			}
		}
	}
	return "", errors.New("no default browser is set for https")
}

// defaultsFor reads the [Default Applications] entry for mime from the
// mimeapps.list at path; a list that does not exist names none.
func defaultsFor(path, mime string) ([]string, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // read only: nothing to flush

	var (
		section string
		ids     []string
		lines   = bufio.NewScanner(f)
	)
	for lines.Scan() {
		line := strings.TrimSpace(lines.Text())
		if strings.HasPrefix(line, "[") {
			section = line
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || section != "[Default Applications]" || strings.TrimSpace(key) != mime {
			continue
		}
		for _, id := range strings.Split(value, ";") {
			if id = strings.TrimSpace(id); id != "" {
				ids = append(ids, id)
			}
		}
	}
	if err := lines.Err(); err != nil {
		return nil, fmt.Errorf("cannot read %s: %w", path, err)
	}
	return ids, nil
}

// nativeHostsDir is where the browser with desktop file id reads native
// messaging host manifests from, and which form it reads.
func nativeHostsDir(id string, x xdgDirs, home string) (string, browserFamily, bool) {
	b, ok := nativeHosts[id]
	if !ok {
		return "", 0, false
	}
	if b.family == firefox {
		return filepath.Join(home, filepath.FromSlash(b.dir)), firefox, true
	}
	return filepath.Join(x.configHome, filepath.FromSlash(b.dir), "NativeMessagingHosts"), chromium, true
}

// installTarget is the directory and manifest form bwv oidc install writes:
// the default browser's, with dir and browser, the flags, overriding them.
func installTarget(dir, browser string, x xdgDirs, home string) (string, browserFamily, error) {
	var (
		family browserFamily
		known  bool
	)
	switch browser {
	case "chromium":
		family, known = chromium, true
	case "firefox":
		family, known = firefox, true
	case "":
	default:
		return "", 0, fmt.Errorf("--browser %q: want chromium or firefox", browser)
	}
	if dir != "" && known {
		return dir, family, nil
	}

	id, err := defaultBrowser(x)
	if err != nil {
		return "", 0, fmt.Errorf("%w; pass --dir and --browser", err)
	}
	defDir, defFamily, ok := nativeHostsDir(id, x, home)
	switch {
	case !ok && dir == "":
		return "", 0, fmt.Errorf("bwv does not know where %s reads native messaging hosts from; pass --dir", id)
	case !ok:
		return "", 0, fmt.Errorf("bwv cannot tell which manifest %s reads; pass --browser", id)
	}
	if dir == "" {
		dir = defDir
	}
	if !known {
		family = defFamily
	}
	return dir, family, nil
}

// nativeManifest is the host manifest for family, naming the host at path.
func nativeManifest(family browserFamily, path string) ([]byte, error) {
	m := struct {
		Name              string   `json:"name"`
		Description       string   `json:"description"`
		Path              string   `json:"path"`
		Type              string   `json:"type"`
		AllowedOrigins    []string `json:"allowed_origins,omitempty"`
		AllowedExtensions []string `json:"allowed_extensions,omitempty"`
	}{
		Name:        oidc.NativeHostName,
		Description: "bwv silent sign-in",
		Path:        path,
		Type:        "stdio",
	}
	if family == firefox {
		m.AllowedExtensions = []string{oidc.FirefoxExtensionID}
	} else {
		m.AllowedOrigins = []string{"chrome-extension://" + oidc.ChromiumExtensionID + "/"}
	}
	b, err := json.MarshalIndent(m, "", "  ")
	return append(b, '\n'), err
}

// installHost links link to self and writes the manifest naming it into dir,
// returning the manifest's path. A file in the link's place that is not a
// link to bwv is never replaced.
func installHost(dir string, family browserFamily, self, link string) (string, error) {
	link, err := filepath.Abs(link)
	if err != nil {
		return "", err
	}
	ours, err := links.Ours(self)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		return "", fmt.Errorf("cannot create %s: %w", filepath.Dir(link), err)
	}
	switch o, err := links.Place(link, self, filepath.Base(link), ours); {
	case err != nil:
		return "", err
	case o == links.Skipped:
		return "", fmt.Errorf("%s is in the way: it is not a link to bwv", link)
	}

	b, err := nativeManifest(family, link)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("cannot create %s: %w", dir, err)
	}
	manifest := filepath.Join(dir, oidc.NativeHostName+".json")
	if err := os.WriteFile(manifest, b, 0o644); err != nil {
		return "", fmt.Errorf("cannot write %s: %w", manifest, err)
	}
	return manifest, nil
}

// oidcInstalled is what bwv oidc install did.
type oidcInstalled struct {
	manifest        string
	handlers        links.Result
	desktopEntry    string
	desktopEntryDid links.Outcome
}

// installOIDC installs silent sign-in for bwv at self, with data the bwv data
// directory: the native messaging host, its manifest in hostsDir in family's
// form, the sign-in handler links, and bwv's desktop entry in applications.
func installOIDC(hostsDir string, family browserFamily, self, data, applications string) (oidcInstalled, error) {
	var r oidcInstalled
	manifest, err := installHost(hostsDir, family, self, filepath.Join(data, oidc.HostLinkName))
	if err != nil {
		return r, err
	}
	r.manifest = manifest
	if r.handlers, err = links.Handlers(filepath.Join(data, "oidc"), self); err != nil {
		return r, err
	}
	r.desktopEntry, r.desktopEntryDid, err = installDesktopEntry(applications, self)
	return r, err
}
