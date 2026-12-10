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
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/notapipeline/bwv/v2/pkg/links"
	"github.com/notapipeline/bwv/v2/pkg/session"
)

// desktopEntryMarker marks a desktop entry bwv wrote, and so may rewrite.
const desktopEntryMarker = "X-Bwv-Generated=true"

// installDesktopEntry writes bwv.desktop, naming bwv at self, into
// applications, so notification servers can find the application bwv's
// notifications name. It returns the entry's path and what it did: an entry
// that is not a file bwv wrote is never replaced, and is skipped.
func installDesktopEntry(applications, self string) (string, links.Outcome, error) {
	p := filepath.Join(applications, session.DesktopEntry+".desktop")
	want, err := desktopEntry(self)
	if err != nil {
		return p, links.Skipped, err
	}

	did := links.Created
	switch fi, err := os.Lstat(p); {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return p, links.Skipped, fmt.Errorf("cannot inspect %s: %w", p, err)
	case !fi.Mode().IsRegular():
		return p, links.Skipped, nil
	default:
		b, err := os.ReadFile(p)
		if err != nil {
			return p, links.Skipped, fmt.Errorf("cannot read %s: %w", p, err)
		}
		if string(b) == want {
			return p, links.Kept, nil
		}
		if !slices.Contains(strings.Split(string(b), "\n"), desktopEntryMarker) {
			return p, links.Skipped, nil
		}
		did = links.Updated
	}

	if err := os.MkdirAll(applications, 0o755); err != nil {
		return p, links.Skipped, fmt.Errorf("cannot create %s: %w", applications, err)
	}
	if err := os.WriteFile(p, []byte(want), 0o644); err != nil {
		return p, links.Skipped, fmt.Errorf("cannot write %s: %w", p, err)
	}
	return p, did, nil
}

// desktopEntry is bwv.desktop for bwv at self: hidden from menus, there only
// to name bwv's notifications.
func desktopEntry(self string) (string, error) {
	exec, err := desktopExec(self)
	if err != nil {
		return "", err
	}
	return strings.Join([]string{
		"[Desktop Entry]",
		"Type=Application",
		"Name=bwv",
		"Comment=Bitwarden vault daemon: secrets and silent sign-in for your commands",
		"Exec=" + exec,
		"Icon=dialog-password",
		"NoDisplay=true",
		"Terminal=false",
		desktopEntryMarker,
	}, "\n") + "\n", nil
}

// execReserved are the characters the Desktop Entry Specification reserves
// in an Exec argument, which must then be quoted.
const execReserved = " \t\"'\\><~|&;$*?#()`"

// desktopExec is path as the Exec key's value: quoted and escaped as the
// Desktop Entry Specification requires, the string escape applied over the
// quoting, and % doubled. A path with a line break cannot be written.
func desktopExec(path string) (string, error) {
	if strings.ContainsAny(path, "\n\r") {
		return "", fmt.Errorf("cannot name %q in a desktop entry: it holds a line break", path)
	}
	if strings.ContainsAny(path, execReserved) {
		quoted := strings.NewReplacer(`"`, `\"`, "`", "\\`", "$", `\$`, `\`, `\\`).Replace(path)
		path = `"` + strings.ReplaceAll(quoted, `\`, `\\`) + `"`
	}
	return strings.ReplaceAll(path, "%", "%%"), nil
}
