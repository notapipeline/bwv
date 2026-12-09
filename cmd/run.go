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

	"github.com/spf13/cobra"
)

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
