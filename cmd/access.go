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
	"io"
	"log"
	"os"

	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/notapipeline/bwv/v2/pkg/types"
	"github.com/spf13/cobra"
)

var accessCmd = &cobra.Command{
	Use:   "access [command[@label]]",
	Short: "List which commands get which variables, without values",
	Long: `
List what the vault's command fields grant: for each command, the variables
it is given and the item and field each comes from. With a command, only
that command's. Values are never shown. A command an item's oidc field names
for silent sign-in is listed with "(silent sign-in)" in place of a variable.
Without a command, the entries of the oidc-connector fields follow, in vault
order, each as pattern=connector with "(Dex connector)" in place of a
variable.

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

// printGrants renders grants as a table.
func printGrants(w io.Writer, grants []types.Grant) {
	t := table.NewWriter()
	t.SetOutputMirror(w)
	t.AppendHeader(table.Row{"Command", "Variable", "Item", "Field", "Problem"})
	for _, g := range grants {
		command, variable := g.Command, g.Variable
		switch {
		case g.OIDC:
			variable = "(silent sign-in)"
		case g.Rule != "":
			command, variable = g.Rule, "(Dex connector)"
		}
		t.AppendRow(table.Row{command, variable, g.Item, g.Source, g.Problem})
	}
	t.Render()
}
