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

	"github.com/notapipeline/bwv/v2/pkg/links"
	"github.com/spf13/cobra"
)

var linkDir string

var linksCmd = &cobra.Command{
	Use:   "links",
	Short: "Link every command the vault names to bwv",
	Long: `
Make the link directory hold one link to bwv for each command the vault's
command and oidc fields name, glab and glab@work alike, and remove links to
bwv whose command no longer appears. The sign-in handler directory,
$XDG_DATA_HOME/bwv/oidc, is made to hold links to bwv as xdg-open,
x-www-browser and www-browser, which commands on the oidc list find first on
PATH. Put the directory first on PATH, for example in
~/.config/environment.d/, and each command then runs through bwv with its
variables.

bwv serve does the same after every vault sync, so this is only needed for a
directory given with --dir, or to see what it does.

bwv's own link directory, $XDG_DATA_HOME/bwv/bin, holds nothing but bwv's
links: any other file, link or directory in it is removed, and reported.
bwv refuses to clear it if it is a link, or does not resolve to a bwv/bin
directory. A directory given with --dir may be shared: a file there that is
not a link to bwv is never touched, and the command it would have been is
skipped, and reported.`,
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		var err error
		if linkDir == "" {
			if linkDir, err = links.DefaultDir(); err != nil {
				fatal("cannot find the link directory: %v", err)
			}
		}
		self, err := os.Executable()
		if err != nil {
			fatal("cannot find bwv itself: %v", err)
		}
		grants := access("")

		r := reportLinked(links.Link(linkDir, self, links.Commands(grants)))
		handlers, err := links.HandlerDir()
		if err != nil {
			fatal("cannot find the sign-in handler directory: %v", err)
		}
		h := reportLinked(links.Handlers(handlers, self))
		if len(r.Skipped)+len(h.Skipped) > 0 {
			os.Exit(1)
		}
	},
}

// reportLinked prints what link did, and exits on its error.
func reportLinked(r links.Result, err error) links.Result {
	printLinked(r)
	for _, name := range r.Skipped {
		fmt.Fprintf(os.Stderr, "skipped %s: not a valid command name, or a file that is not a link to bwv is in the way\n", name)
	}
	if err != nil {
		fatal("%v", err)
	}
	return r
}

// printLinked reports what bwv links did, one line per command.
func printLinked(r links.Result) {
	for _, l := range []struct {
		did   links.Outcome
		names []string
	}{{links.Created, r.Created}, {links.Removed, r.Removed}, {links.Kept, r.Kept}} {
		for _, name := range l.names {
			fmt.Printf("%s %s\n", l.did, name)
		}
	}
}

func init() {
	rootCmd.AddCommand(runCmd, linksCmd, accessCmd)
	linksCmd.Flags().StringVar(&linkDir, "dir", "", "Directory to keep the links in (default $XDG_DATA_HOME/bwv/bin, or ~/.local/share/bwv/bin)")
}
