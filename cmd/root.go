/*
 *   Copyright 2023 Martin Proffitt <mproffitt@choclab.net>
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
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/notapipeline/bwv/pkg/bwv"
	"github.com/notapipeline/bwv/pkg/types"
	"github.com/spf13/cobra"
)

var vaultItem types.VaultItem = types.VaultItem{}
var clientCmd types.ClientCmd = types.ClientCmd{}

var cfgFile string

// rootCmd represents the base command when called without any subcommands
var rootCmd = &cobra.Command{
	Use:   "bwv",
	Short: "Bitwarden vault client",
	Long: `
Bitwarden vault client

This is a client for the Bitwarden vault. It can be used to retrieve secrets
from the vault and store them in the environment.

If called without any subcommands it asks the bwv server on the session bus for
the secret at the specified path.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if len(os.Args[1:]) == 0 {
			return cmd.Help()
		}
		// --notes is a request for one more property; --secure-notes is a
		// filter the server applies to the matched items.
		if vaultItem.Notes {
			vaultItem.Parameters = append(vaultItem.Parameters, "notes")
		}

		// Send to server
		var (
			ctx         = context.Background()
			err         error
			fields      = "fields=" + strings.Join(vaultItem.Fields, ",")
			props       = "properties=" + strings.Join(vaultItem.Parameters, ",")
			attachments strings.Builder
		)
		attachments.WriteString("attachments=" + strings.Join(vaultItem.Attachments, ","))

		if vaultItem.Path == "" {
			return fmt.Errorf("no path specified")
		}

		var parts []string
		if parts = strings.Split(vaultItem.Path, "?"); len(parts) > 1 {
			vaultItem.Path = parts[0]
			parts = strings.Split(parts[1], "&")
			for _, p := range parts {
				if after, ok := strings.CutPrefix(p, "fields="); ok {
					fields += "," + after
				} else if after, ok := strings.CutPrefix(p, "properties="); ok {
					props += "," + after
				} else if after, ok := strings.CutPrefix(p, "attachments="); ok {
					attachments.WriteString("," + after)
				}
			}
		}

		var getProperties = make([]string, 0)
		if attachments.String() != "attachments=" {
			getProperties = append(getProperties, attachments.String())
		}

		if fields != "fields=" {
			getProperties = append(getProperties, fields)
		}

		if props != "properties=" {
			getProperties = append(getProperties, props)
		}

		if vaultItem.SecureNotes {
			getProperties = append(getProperties, "securenotes=true")
		}

		var parameters = strings.Join(getProperties, "&")

		var c *bwv.Client
		if c, err = client(); err != nil {
			fatal("%s", err)
			return nil
		}
		defer func() {
			if err := c.Close(); err != nil {
				log.Printf("could not close the bus connection: %v", err)
			}
		}()

		var (
			path  string
			query types.Query
		)
		if path, query, err = toQuery(vaultItem.Path, parameters); err != nil {
			fatal("unable to read %q: %q", vaultItem.Path, err)
		}

		var r types.SecretResponse
		if r, err = c.Raw(ctx, path, query); err != nil {
			fatal("unable to read %q: %q", vaultItem.Path, err)
		}

		var (
			ok    bool
			items []any
		)
		if _, ok = r.Message.(map[string]any); ok {
			if _, ok := r.Message.(map[string]any)["name"]; !ok {
				r.Message.(map[string]any)["name"] = vaultItem.Path
			}
		}

		if items, ok = r.Message.([]any); ok {
			for index, item := range items {
				if name, ok := item.(map[string]any)["name"]; ok {
					var n = strings.ReplaceAll(vaultItem.Path, "*", "")
					if filepath.Base(n) != name.(string) {
						n = filepath.Join(n, name.(string))
					}

					r.Message.([]any)[index].(map[string]any)["name"] = n
				}
			}
		}

		if err = printResponse(r); err != nil {
			fatal("unable to print response: %q", err)
		}
		return nil
	},
}

// toQuery reads path and parameters exactly as the HTTP server bwv used to
// serve the CLI parsed its request URL, so the flags and ?fields=… parameters
// keep the meaning they always had.
func toQuery(path, parameters string) (string, types.Query, error) {
	var q types.Query
	u, err := url.Parse("/" + strings.TrimLeft(path, "/") + "?" + parameters)
	if err != nil {
		return "", q, err
	}

	for k, v := range u.Query() {
		var values = strings.Split(v[0], ",")
		switch k {
		case "fields":
			q.Fields = values
		case "properties":
			q.Properties = values
		case "attachments":
			q.Attachments = values
		case "securenotes":
			b, err := strconv.ParseBool(v[0])
			q.SecureNotes = v[0] == "" || (err == nil && b)
		}
	}
	return strings.TrimLeft(u.Path, "/"), q, nil
}

// Execute adds all child commands to the root command and sets flags appropriately.
// This is called by main.main(). It only needs to happen once to the rootCmd.
func Execute() {
	rootCmd.SilenceErrors = true
	if c, err := rootCmd.ExecuteC(); err != nil {
		if rootCmd != c {
			return
		}

		// This is kinda ugly but we want to be able to ask for a path
		// without specifying the flag. So we'll try to map any unknown
		// single argument to the path flag and re-trigger the command.
		var args = make([]string, 0)
		args = append(args, os.Args[0])
		for i := 1; i < len(os.Args); {
			var f = os.Args[i]
			switch f {
			case "-t", "--token", "-f", "--fields", "-p", "--params",
				"-a", "--attachments", "-P", "--path", "-o", "--output":
				fallthrough
			case "--config", "--server", "--port", "--cert", "--key":
				args = append(args, os.Args[i])
				args = append(args, os.Args[i+1])
				i += 2
			case "-n", "--notes", "--secure-notes",
				"--skip-verify", "--debug", "--quiet":
				args = append(args, os.Args[i])
				i++
			default:
				args = append(args, "-P")
				args = append(args, f)
				i++
			}
		}
		os.Args = args
		rootCmd.SilenceUsage = true
		if err = rootCmd.Execute(); err != nil {
			fatal("Error: %s", err)
		}
	}
}

func init() {
	// These are conistent across all commands
	rootCmd.PersistentFlags().StringVar(&cfgFile, "config", "", "config file (default is $HOME/.config/bwv/client.yaml)")
	// The server is reached on the session bus now. These are still accepted
	// so existing invocations keep working, and ignored.
	rootCmd.PersistentFlags().StringVar(new(string), "server", "", "")
	rootCmd.PersistentFlags().IntVar(new(int), "port", 0, "")
	rootCmd.PersistentFlags().BoolVar(new(bool), "skip-verify", false, "")
	for _, f := range []string{"server", "port", "skip-verify"} {
		if err := rootCmd.PersistentFlags().MarkDeprecated(f, "bwv is reached on the session bus; ignored"); err != nil {
			panic(err)
		}
	}
	rootCmd.PersistentFlags().BoolVar(&clientCmd.Debug, "debug", false, "enable debug logging")
	rootCmd.PersistentFlags().BoolVar(&clientCmd.Quiet, "quiet", false, "disable all logging")

	// these are for the client
	rootCmd.Flags().StringSliceVarP(&vaultItem.Fields, "fields", "f", []string{}, "Retrieve the field(s) from a vault item (may be specified multiple times)")
	rootCmd.Flags().StringSliceVarP(&vaultItem.Parameters, "params", "p", []string{}, "Retrieve the parameter(s) from a vault item (may be specified multiple times)")
	rootCmd.Flags().StringSliceVarP(&vaultItem.Attachments, "attachments", "a", []string{}, "Retrieve the attachment(s) from a vault item (may be specified multiple times)")
	rootCmd.Flags().StringVarP(&vaultItem.Path, "path", "P", "", "Path to the vault item")
	rootCmd.Flags().StringVarP(new(string), "token", "t", "", "")
	if err := rootCmd.Flags().MarkDeprecated("token", "bwv is reached on the session bus; ignored"); err != nil {
		panic(err)
	}
	rootCmd.Flags().StringVarP(&clientCmd.Output, "output", "o", "", "Output format (json, yaml, table, secret (default json))")
	rootCmd.Flags().BoolVarP(&vaultItem.Notes, "notes", "n", false, "Retrieve the note attached to the vault item")
	rootCmd.Flags().BoolVar(&vaultItem.SecureNotes, "secure-notes", false, "Restrict matches to Secure Note items")
}
