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
	"fmt"
	"os"
	"path/filepath"

	"github.com/notapipeline/bwv/v2/pkg/links"
	"github.com/notapipeline/bwv/v2/pkg/oidc"
	"github.com/spf13/cobra"
)

var (
	hostsDir    string
	hostBrowser string
)

var oidcCmd = &cobra.Command{
	Use:   "oidc",
	Short: "Silent browser sign-in for the commands the vault names",
	Long: `
Commands an item's oidc field names sign in through the browser without a
window: run through bwv, they find bwv first on PATH as their browser opener,
and bwv has the bwv browser extension complete the sign-in in your own
browser profile. See bwv oidc install.`,
}

var oidcInstallCmd = &cobra.Command{
	Use:   "install",
	Short: "Install the native messaging host for the bwv browser extension",
	Long: `
Link bwv as $XDG_DATA_HOME/bwv/bwv-oidc-host, and write the native messaging
host manifest naming it, io.github.notapipeline.bwv.json, into the
NativeMessagingHosts directory of your default browser: the https handler of
your mimeapps.list. Only the bwv extension may start the host.

Make the sign-in handler directory, $XDG_DATA_HOME/bwv/oidc, hold links to
bwv as xdg-open, x-www-browser and www-browser, as bwv links does. A file
there that is not a link to bwv is never touched: it is skipped, and
reported.

Write $XDG_DATA_HOME/applications/bwv.desktop, hidden from menus, which
bwv's notifications name so the desktop keeps them in its history. bwv marks
the file it writes with X-Bwv-Generated=true and rewrites only a file so
marked; any other bwv.desktop is skipped, and reported.

--dir writes the manifest elsewhere; --browser (chromium or firefox) says
which form of manifest to write when bwv cannot tell from the default
browser.`,
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		home, err := os.UserHomeDir()
		if err != nil {
			fatal("cannot find the home directory: %v", err)
		}
		x := xdgFromEnv(home)
		dir, family, err := installTarget(hostsDir, hostBrowser, x, home)
		if err != nil {
			fatal("%v", err)
		}
		self, err := os.Executable()
		if err != nil {
			fatal("cannot find bwv itself: %v", err)
		}
		data, err := links.DataDir()
		if err != nil {
			fatal("cannot find the bwv data directory: %v", err)
		}
		r, err := installOIDC(dir, family, self, data, filepath.Join(x.dataHome, "applications"))
		if r.manifest != "" {
			fmt.Printf("installed %s (%s) for %s\n", r.manifest, family, filepath.Join(data, oidc.HostLinkName))
		}
		reportLinked(r.handlers, err)
		if r.desktopEntryDid == links.Skipped {
			fmt.Fprintf(os.Stderr, "skipped %s: bwv did not write it, so it is left alone; notifications may not stay in the desktop's history\n", r.desktopEntry)
		} else {
			fmt.Printf("%s %s\n", r.desktopEntryDid, r.desktopEntry)
		}
		if len(r.handlers.Skipped) > 0 || r.desktopEntryDid == links.Skipped {
			os.Exit(1)
		}
	},
}

func init() {
	rootCmd.AddCommand(oidcCmd)
	oidcCmd.AddCommand(oidcInstallCmd)
	oidcInstallCmd.Flags().StringVar(&hostsDir, "dir", "", "Directory to write the manifest to (default: the default browser's NativeMessagingHosts)")
	oidcInstallCmd.Flags().StringVar(&hostBrowser, "browser", "", "Manifest form to write: chromium or firefox (default: the default browser's)")
}
