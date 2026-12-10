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
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/notapipeline/bwv/v2/pkg/links"
)

// write puts content at root/rel.
func write(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// xdgFixture is a home with XDG directories under root and the given desktop
// files installed in the system data directory.
func xdgFixture(t *testing.T, installed ...string) (xdgDirs, string) {
	t.Helper()
	root := t.TempDir()
	x := xdgDirs{
		configHome: filepath.Join(root, "home", ".config"),
		configDirs: []string{filepath.Join(root, "etc", "xdg")},
		dataHome:   filepath.Join(root, "home", ".local", "share"),
		dataDirs:   []string{filepath.Join(root, "usr", "local", "share"), filepath.Join(root, "usr", "share")},
		desktops:   []string{"kde"},
	}
	for _, id := range installed {
		write(t, x.dataDirs[1], filepath.Join("applications", id), "[Desktop Entry]\n")
	}
	return x, filepath.Join(root, "home")
}

func TestDefaultBrowserFollowsTheMimeAppsOrder(t *testing.T) {
	x, _ := xdgFixture(t, "brave-browser.desktop", "firefox.desktop", "google-chrome.desktop")
	write(t, x.dataDirs[1], "applications/mimeapps.list", "[Default Applications]\nx-scheme-handler/https=google-chrome.desktop\n")
	write(t, x.configDirs[0], "mimeapps.list", "[Default Applications]\nx-scheme-handler/https=firefox.desktop\n")
	write(t, x.configHome, "mimeapps.list", "[Added Associations]\nx-scheme-handler/https=google-chrome.desktop;\n[Default Applications]\nx-scheme-handler/http=firefox.desktop\nx-scheme-handler/https=missing.desktop;brave-browser.desktop;\n")

	if got, err := defaultBrowser(x); err != nil || got != "brave-browser.desktop" {
		t.Errorf("defaultBrowser() = %q, %v; want the first installed default of the user's list", got, err)
	}

	write(t, x.configHome, "kde-mimeapps.list", "[Default Applications]\nx-scheme-handler/https=firefox.desktop\n")
	if got, err := defaultBrowser(x); err != nil || got != "firefox.desktop" {
		t.Errorf("defaultBrowser() = %q, %v; want the desktop's own list first", got, err)
	}
}

func TestDefaultBrowserFallsThroughToTheSystem(t *testing.T) {
	x, _ := xdgFixture(t, "google-chrome.desktop")
	write(t, x.configHome, "mimeapps.list", "[Default Applications]\nx-scheme-handler/https=uninstalled.desktop\n")
	write(t, x.dataDirs[1], "applications/mimeapps.list", "[Default Applications]\nx-scheme-handler/https=google-chrome.desktop\n")
	if got, err := defaultBrowser(x); err != nil || got != "google-chrome.desktop" {
		t.Errorf("defaultBrowser() = %q, %v", got, err)
	}

	x, _ = xdgFixture(t)
	if _, err := defaultBrowser(x); err == nil {
		t.Error("defaultBrowser() with no default returned no error")
	}
}

func TestNativeHostsDir(t *testing.T) {
	x, home := xdgFixture(t)
	for id, want := range map[string]struct {
		dir    string
		family browserFamily
	}{
		"brave-browser.desktop":       {filepath.Join(x.configHome, "BraveSoftware", "Brave-Browser", "NativeMessagingHosts"), chromium},
		"google-chrome.desktop":       {filepath.Join(x.configHome, "google-chrome", "NativeMessagingHosts"), chromium},
		"chromium-browser.desktop":    {filepath.Join(x.configHome, "chromium", "NativeMessagingHosts"), chromium},
		"firefox.desktop":             {filepath.Join(home, ".mozilla", "native-messaging-hosts"), firefox},
		"org.mozilla.firefox.desktop": {filepath.Join(home, ".mozilla", "native-messaging-hosts"), firefox},
	} {
		dir, family, ok := nativeHostsDir(id, x, home)
		if !ok || dir != want.dir || family != want.family {
			t.Errorf("nativeHostsDir(%s) = %q, %v, %v; want %q, %v", id, dir, family, ok, want.dir, want.family)
		}
	}
	if _, _, ok := nativeHostsDir("com.brave.Browser.desktop", x, home); ok {
		t.Error("nativeHostsDir() knows a browser it cannot reach")
	}
}

func TestNativeManifest(t *testing.T) {
	for family, want := range map[browserFamily]string{
		chromium: `"allowed_origins":["chrome-extension://dblojiiidgkdmkiocedegkaldlcldbfi/"]`,
		firefox:  `"allowed_extensions":["bwv-oidc@notapipeline"]`,
	} {
		b, err := nativeManifest(family, "/home/me/.local/share/bwv/bwv-oidc-host")
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatalf("manifest is not JSON: %v", err)
		}
		if m["name"] != "io.github.notapipeline.bwv" || m["type"] != "stdio" || m["path"] != "/home/me/.local/share/bwv/bwv-oidc-host" || m["description"] == "" {
			t.Errorf("manifest %s", b)
		}
		compact, _ := json.Marshal(m)
		if !strings.Contains(string(compact), want) || len(m) != 5 {
			t.Errorf("%v manifest %s, want it to carry %s alone", family, compact, want)
		}
	}
}

func TestInstallHost(t *testing.T) {
	root := t.TempDir()
	self := executable(t, filepath.Join(root, "usr", "bin"), "bwv")
	dir := filepath.Join(root, "hosts")
	link := filepath.Join(root, "data", "bwv", "bwv-oidc-host")

	for i := 0; i < 2; i++ {
		manifest, err := installHost(dir, chromium, self, link)
		if err != nil {
			t.Fatalf("installHost() run %d error = %v", i, err)
		}
		if manifest != filepath.Join(dir, "io.github.notapipeline.bwv.json") {
			t.Errorf("manifest written to %s", manifest)
		}
		b, err := os.ReadFile(manifest)
		if err != nil || !strings.Contains(string(b), `"path": "`+link+`"`) {
			t.Errorf("manifest %s, %v; want its path to be the link", b, err)
		}
		if target, err := os.Readlink(link); err != nil || target != self {
			t.Errorf("%s links to %q, %v; want bwv", link, target, err)
		}
	}

	write(t, root, "data/bwv/other/bwv-oidc-host", "#!/bin/sh\n")
	if _, err := installHost(dir, chromium, self, filepath.Join(root, "data", "bwv", "other", "bwv-oidc-host")); err == nil {
		t.Error("installHost() over a file that is not a link to bwv returned no error")
	}
}

func TestInstallOIDCLinksTheHandlers(t *testing.T) {
	root := t.TempDir()
	self := executable(t, filepath.Join(root, "usr", "bin"), "bwv")
	data := filepath.Join(root, "data", "bwv")
	handlers := filepath.Join(data, "oidc")

	r, err := installOIDC(filepath.Join(root, "hosts"), chromium, self, data, filepath.Join(root, "applications"))
	if err != nil {
		t.Fatalf("installOIDC() error = %v", err)
	}
	if !slices.Equal(r.handlers.Created, []string{"www-browser", "x-www-browser", "xdg-open"}) {
		t.Errorf("installOIDC() created handlers %v, want all three", r.handlers.Created)
	}
	for _, name := range []string{"xdg-open", "x-www-browser", "www-browser"} {
		if target, err := os.Readlink(filepath.Join(handlers, name)); err != nil || target != self {
			t.Errorf("%s links to %q, %v; want bwv", name, target, err)
		}
	}

	if err := os.Remove(filepath.Join(handlers, "www-browser")); err != nil {
		t.Fatal(err)
	}
	write(t, handlers, "www-browser", "#!/bin/sh\n")
	if r, err = installOIDC(filepath.Join(root, "hosts"), chromium, self, data, filepath.Join(root, "applications")); err != nil {
		t.Fatalf("installOIDC() run 2 error = %v", err)
	}
	if !slices.Equal(r.handlers.Kept, []string{"x-www-browser", "xdg-open"}) || !slices.Equal(r.handlers.Skipped, []string{"www-browser"}) {
		t.Errorf("installOIDC() run 2 handlers = %+v; want two kept, and the file in the way skipped", r.handlers)
	}
	if b, err := os.ReadFile(filepath.Join(handlers, "www-browser")); err != nil || string(b) != "#!/bin/sh\n" {
		t.Errorf("www-browser = %q, %v; a file that is not a link to bwv must be left alone", b, err)
	}
}

func TestInstallOIDCWritesTheDesktopEntry(t *testing.T) {
	root := t.TempDir()
	self := executable(t, filepath.Join(root, "my bin"), "bwv")
	data := filepath.Join(root, "data", "bwv")
	applications := filepath.Join(root, "applications")
	entry := filepath.Join(applications, "bwv.desktop")
	install := func() oidcInstalled {
		t.Helper()
		r, err := installOIDC(filepath.Join(root, "hosts"), chromium, self, data, applications)
		if err != nil {
			t.Fatalf("installOIDC() error = %v", err)
		}
		if r.desktopEntry != entry {
			t.Errorf("desktop entry reported as %q, want %q", r.desktopEntry, entry)
		}
		return r
	}

	if r := install(); r.desktopEntryDid != links.Created {
		t.Errorf("desktop entry %v, want created", r.desktopEntryDid)
	}
	b, err := os.ReadFile(entry)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		"[Desktop Entry]", "Type=Application", "Name=bwv", "Exec=\"" + self + "\"",
		"Icon=dialog-password", "NoDisplay=true", "Terminal=false", "X-Bwv-Generated=true",
	} {
		if !slices.Contains(strings.Split(string(b), "\n"), line) {
			t.Errorf("bwv.desktop lacks %q:\n%s", line, b)
		}
	}
	if !strings.HasPrefix(string(b), "[Desktop Entry]\n") || !strings.Contains(string(b), "\nComment=") {
		t.Errorf("bwv.desktop = %s; want a [Desktop Entry] group with a Comment", b)
	}

	if r := install(); r.desktopEntryDid != links.Kept {
		t.Errorf("desktop entry %v on a second run, want kept", r.desktopEntryDid)
	}

	write(t, applications, "bwv.desktop", "[Desktop Entry]\nExec=/old/bwv\nX-Bwv-Generated=true\n")
	if r := install(); r.desktopEntryDid != links.Updated {
		t.Errorf("desktop entry %v over one bwv wrote, want updated", r.desktopEntryDid)
	}
	if got, err := os.ReadFile(entry); err != nil || string(got) != string(b) {
		t.Errorf("bwv.desktop = %q, %v; want it rewritten", got, err)
	}

	foreign := "[Desktop Entry]\nType=Application\nName=Mine\nExec=/opt/mine\n"
	write(t, applications, "bwv.desktop", foreign)
	if r := install(); r.desktopEntryDid != links.Skipped {
		t.Errorf("desktop entry %v over one bwv did not write, want skipped", r.desktopEntryDid)
	}
	if got, err := os.ReadFile(entry); err != nil || string(got) != foreign {
		t.Errorf("bwv.desktop = %q, %v; one bwv did not write must be left alone", got, err)
	}

	mine := filepath.Join(root, "mine.desktop")
	write(t, root, "mine.desktop", "[Desktop Entry]\nX-Bwv-Generated=true\n")
	if err := os.Remove(entry); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(mine, entry); err != nil {
		t.Fatal(err)
	}
	if r := install(); r.desktopEntryDid != links.Skipped {
		t.Errorf("desktop entry %v over a link, want skipped", r.desktopEntryDid)
	}
	if got, err := os.ReadFile(mine); err != nil || string(got) != "[Desktop Entry]\nX-Bwv-Generated=true\n" {
		t.Errorf("the link's target = %q, %v; want it untouched", got, err)
	}
}

func TestDesktopExec(t *testing.T) {
	for path, want := range map[string]string{
		"/usr/bin/bwv":         "/usr/bin/bwv",
		"/opt/my bwv/bwv":      `"/opt/my bwv/bwv"`,
		"/opt/100%/bwv":        "/opt/100%%/bwv",
		"/opt/a$b/bwv":         `"/opt/a\\$b/bwv"`,
		`/opt/back\slash/bwv`:  `"/opt/back\\\\slash/bwv"`,
		"/opt/q\"uote 50%/bwv": `"/opt/q\\"uote 50%%/bwv"`,
	} {
		if got, err := desktopExec(path); err != nil || got != want {
			t.Errorf("desktopExec(%q) = %q, %v; want %q", path, got, err, want)
		}
	}
	if _, err := desktopExec("/opt/new\nline/bwv"); err == nil {
		t.Error("desktopExec() of a path with a newline returned no error")
	}
}

func TestInstallTarget(t *testing.T) {
	x, home := xdgFixture(t, "brave-browser.desktop", "unknown.desktop")
	write(t, x.configHome, "mimeapps.list", "[Default Applications]\nx-scheme-handler/https=brave-browser.desktop\n")

	dir, family, err := installTarget("", "", x, home)
	if err != nil || dir != filepath.Join(x.configHome, "BraveSoftware", "Brave-Browser", "NativeMessagingHosts") || family != chromium {
		t.Errorf("installTarget() = %q, %v, %v", dir, family, err)
	}
	if dir, family, err = installTarget("/elsewhere", "", x, home); err != nil || dir != "/elsewhere" || family != chromium {
		t.Errorf("installTarget(--dir) = %q, %v, %v; want the default browser's family there", dir, family, err)
	}
	if dir, family, err = installTarget("/elsewhere", "firefox", x, home); err != nil || dir != "/elsewhere" || family != firefox {
		t.Errorf("installTarget(--dir, --browser firefox) = %q, %v, %v", dir, family, err)
	}
	if _, _, err = installTarget("", "opera", x, home); err == nil {
		t.Error("installTarget(--browser opera) returned no error")
	}

	write(t, x.configHome, "mimeapps.list", "[Default Applications]\nx-scheme-handler/https=unknown.desktop\n")
	if _, _, err = installTarget("", "", x, home); err == nil || !strings.Contains(err.Error(), "--dir") {
		t.Errorf("installTarget() for an unknown browser error = %v, want it to name --dir", err)
	}
	if _, _, err = installTarget("/elsewhere", "", x, home); err == nil || !strings.Contains(err.Error(), "--browser") {
		t.Errorf("installTarget(--dir) for an unknown browser error = %v, want it to name --browser", err)
	}
	if dir, family, err = installTarget("/elsewhere", "chromium", x, home); err != nil || dir != "/elsewhere" || family != chromium {
		t.Errorf("installTarget(--dir, --browser chromium) = %q, %v, %v", dir, family, err)
	}
}

func TestXDGFromEnv(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_CONFIG_DIRS", "")
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("XDG_DATA_DIRS", "")
	t.Setenv("XDG_CURRENT_DESKTOP", "KDE:Plasma")
	x := xdgFromEnv("/home/me")
	if x.configHome != "/home/me/.config" || x.dataHome != "/home/me/.local/share" ||
		strings.Join(x.configDirs, ":") != "/etc/xdg" || strings.Join(x.dataDirs, ":") != "/usr/local/share:/usr/share" ||
		strings.Join(x.desktops, ":") != "kde:plasma" {
		t.Errorf("xdgFromEnv() defaults = %+v", x)
	}

	t.Setenv("XDG_CONFIG_HOME", "/c")
	t.Setenv("XDG_DATA_DIRS", "/a:relative:/b")
	x = xdgFromEnv("/home/me")
	if x.configHome != "/c" || strings.Join(x.dataDirs, ":") != "/a:/b" {
		t.Errorf("xdgFromEnv() = %+v; want the environment, relative paths ignored", x)
	}
}
