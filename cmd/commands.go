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
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"

	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/notapipeline/bwv/v2/pkg/types"
	"github.com/spf13/cobra"
)

var linkDir string

var runCmd = &cobra.Command{
	Use:   "run [--] command[@label] [args...]",
	Short: "Run a command with the variables the vault gives it",
	Long: `
Run a command with the variables the vault's command fields give it, as a link
made by bwv links does, without the link. glab@work runs glab with the
variables of the items naming glab@work. Everything after the command is
passed to it unchanged.

The command is never run with part of its variables: if any cannot be
served, bwv exits with the reason instead.`,
	DisableFlagParsing: true,
	Run: func(cmd *cobra.Command, args []string) {
		name, rest, err := runArgs(args)
		if err != nil {
			fatal("%v", err)
		}
		exitAs(name, rest)
	},
}

var linksCmd = &cobra.Command{
	Use:   "links",
	Short: "Link every command the vault names to bwv",
	Long: `
Make the link directory hold one link to bwv for each command the vault's
command fields name, glab and glab@work alike, and remove links to bwv whose
command no longer appears. Put the directory first on PATH, for example in
~/.config/environment.d/, and each command then runs through bwv with its
variables.

A file in the directory that is not a link to bwv is never touched: the
command it would have been is skipped, and reported.`,
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		var err error
		if linkDir == "" {
			if linkDir, err = defaultLinkDir(); err != nil {
				fatal("cannot find the link directory: %v", err)
			}
		}
		self, err := os.Executable()
		if err != nil {
			fatal("cannot find bwv itself: %v", err)
		}
		grants := access("")

		var commands []string
		for _, g := range grants {
			commands = append(commands, g.Command)
		}
		r, err := link(linkDir, self, commands)
		printLinked(r)
		for _, name := range r.Skipped {
			fmt.Fprintf(os.Stderr, "skipped %s: not a valid command name, or a file that is not a link to bwv is in the way\n", name)
		}
		if err != nil {
			fatal("%v", err)
		}
		if len(r.Skipped) > 0 {
			os.Exit(1)
		}
	},
}

var accessCmd = &cobra.Command{
	Use:   "access [command[@label]]",
	Short: "List which commands get which variables, without values",
	Long: `
List what the vault's command fields grant: for each command, the variables
it is given and the item and field each comes from. With a command, only
that command's. Values are never shown.

A grant bwv cannot serve says why under PROBLEM; the command will not run
until it is fixed.`,
	Args: cobra.MaximumNArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		var command string
		if len(args) == 1 {
			command = args[0]
		}
		grants := access(command)
		if len(grants) == 0 && command != "" {
			fatal("no item names %s", command)
		}
		printGrants(os.Stdout, grants)
	},
}

// printLinked reports what bwv links did, one line per command.
func printLinked(r linked) {
	for _, l := range []struct {
		did   outcome
		names []string
	}{{created, r.Created}, {removed, r.Removed}, {kept, r.Kept}} {
		for _, name := range l.names {
			fmt.Printf("%s %s\n", l.did, name)
		}
	}
}

// access asks bwv for the grants of command, or of all commands.
func access(command string) []types.Grant {
	c, err := client()
	if err != nil {
		fatal("%v", err)
	}
	defer func() {
		if err := c.Close(); err != nil {
			log.Printf("could not close the bus connection: %v", err)
		}
	}()
	grants, err := c.Access(context.Background(), command)
	if err != nil {
		fatal("%v", err)
	}
	return grants
}

// runArgs splits bwv run's arguments into the command and its own arguments.
func runArgs(args []string) (string, []string, error) {
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		return "", nil, errors.New("usage: bwv run [--] command[@label] [args...]")
	}
	return args[0], args[1:], nil
}

// printGrants renders grants as a table.
func printGrants(w io.Writer, grants []types.Grant) {
	t := table.NewWriter()
	t.SetOutputMirror(w)
	t.AppendHeader(table.Row{"Command", "Variable", "Item", "Field", "Problem"})
	for _, g := range grants {
		t.AppendRow(table.Row{g.Command, g.Variable, g.Item, g.Source, g.Problem})
	}
	t.Render()
}

func init() {
	rootCmd.AddCommand(runCmd, linksCmd, accessCmd)
	linksCmd.Flags().StringVar(&linkDir, "dir", "", "Directory to keep the links in (default $XDG_DATA_HOME/bwv/bin, or ~/.local/share/bwv/bin)")
}
