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
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/awnumar/memguard"
	"github.com/godbus/dbus/v5"
	"github.com/notapipeline/bwv/v2/pkg/bitw"
	"github.com/notapipeline/bwv/v2/pkg/links"
	"github.com/notapipeline/bwv/v2/pkg/session"
	"github.com/notapipeline/bwv/v2/pkg/types"
	"github.com/notapipeline/bwv/v2/pkg/unix"
	"github.com/spf13/cobra"
)

var serve types.ServeCmd = types.ServeCmd{}

// serveCmd represents the serve command
var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Runs a local server hosting secrets from Bitwarden",
	Long: `The serve command connects to Bitwarden and retrieves the encrypted
	secret store. It then serves the store to your own processes on the
	session bus as io.github.notapipeline.Bwv, the bus name it claims only
	once the vault is unlocked. The bwv client reads secrets from it.

	If --autoload is specified, the server will automatically load all items
	marked with a field "autoload". This is useful for loading secrets into
	the environment when the server starts or for preloading SSH keys into
	the ssh-agent.

	To use the autoload facility, add a field "autoload" to the secret in the
	vault. The value of this field should be "true" to load all attachments for
	the given secret, or a comma-separated list of attachment names to load.

	For example, to load all attachments for a secret, add a field "autoload"
	with the value "true". To load only the attachments "id_rsa" and "id_rsa.pub",
	add a field "autoload" with the value "id_rsa,id_rsa.pub".

	To load a password-protected attachment, add a custom field with the name
	of the attachment and the password as the value. For example, to load a
	secret key with the password "password", add a field "id_rsa" with the
	value "password".

	It is possible to create environment configuration files for each secret
	in the vault. This is achieved by adding a field "environment" to the
	secret. The value of this field should be a comma-separated list of
	fields and properties to load. For example, to be able to load the username
	and password properties, as well as a hidden field "token" then the
	"environment" field should be set to "username,password,token". This will
	create an environment file at ~/.config/bwv/environment/<secret-name>.env
	with the contents:

	  export CIPHER_NAME_USERNAME=<username>
	  export CIPHER_NAME_PASSWORD=<password>
	  export CIPHER_NAME_TOKEN=<token>

	Note: These files will not be automatically loaded into the environment but
	can be sourced using the script:

	  for file in $(ls ~/.config/bwv/environment/*.env); do source $file; done

	This should be added to your shell profile to ensure that the environment
	files are loaded when you start a new shell.

	The environment files will be refreshed from the vault once an hour, or
	when the server receives a SIGHUP signal.

	If --publish-env is specified, the server publishes vault values into the
	systemd user manager's environment, so every unit (and any shell importing
	it) starts with them. Map them with a field "export" on the secret, holding
	a comma separated list of VARIABLE:source pairs, where source is a property
	(password, username, ...) or a custom field. One source may feed several
	variables:

	  GITHUB_TOKEN:full-access-token,GH_TOKEN:full-access-token

	An item that also has a field "command" is left out: its values go only to
	the commands it names (see bwv links), and its environment file is removed
	rather than written.

	After every sync - the first, the one every five minutes and the hourly
	re-authentication - and on SIGHUP, the command links are brought in
	step with the vault exactly as bwv links does: a link for each command
	the vault names, and nothing else in $XDG_DATA_HOME/bwv/bin. A sync that
	names no command changes nothing there. What changed is logged; a
	failure is logged and never stops the server.

	On every sync, a changed value is published again, the Generation property
	of io.github.notapipeline.Bwv on the session bus is bumped, a
	SecretsRotated signal emitted and --secrets-target restarted with
	try-restart, so units declaring PartOf= it pick up the new values.

	Under systemd, run as Type=notify: readiness is reported only once the
	vault is unlocked, synced and published.
	`,

	Run: func(cmd *cobra.Command, args []string) {
		var (
			autoload   chan bool
			signals    = make(chan os.Signal, 1)
			server     = bitw.NewDaemon()
			autoloader *unix.Autoloader
		)

		if serve.Autoload {
			autoload = make(chan bool)
			autoloader = unix.NewAutoloader(server.Bwv)
		}

		conn, err := dbus.ConnectSessionBus()
		if err != nil {
			fatal("could not connect to the session bus: %q", err)
		}

		relink := keepLinks(server.Bwv)

		// Only once the vault is unlocked is bwv put on the bus where clients
		// find it, with the session environment already published.
		server.Ready = func() error {
			service, err := session.NewService(conn, server, serve.SecretsTarget)
			if err != nil {
				return err
			}
			if serve.PublishEnv {
				publish := func() error {
					env, err := server.Bwv.Exports()
					if err != nil {
						log.Printf("[ERROR] some exports were skipped: %v", err)
					}
					return service.Publish(env)
				}
				if err := publish(); err != nil {
					return err
				}
				server.Bwv.OnSync(func() {
					if err := publish(); err != nil {
						log.Printf("[ERROR] %v", err)
					}
				})
			}
			return session.Claim(conn)
		}

		signal.Notify(signals, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
		go func() {
			for {
				s := <-signals
				switch s {
				case syscall.SIGHUP:
					// SIGHUP does not sync, so the links are brought in step
					// with the vault as last synced.
					go relink()
					if autoload == nil {
						log.Println("received SIGHUP, but --autoload is off: nothing to reload")
						continue
					}
					log.Println("received SIGHUP, reloading environment files")
					autoload <- true
				case syscall.SIGINT, syscall.SIGTERM:
					// Exit from here, as startup may still be waiting on the
					// credential store; SafeExit wipes the vault from memory.
					log.Printf("received %s, shutting down", s)
					memguard.SafeExit(0)
				}
			}
		}()

		go func() {
			for range autoload {
				if err := autoloader.AutoLoad(server.Bwv); err != nil {
					log.Printf("failed to autoload: %q", err)
				}
			}
		}()

		if err := server.Serve(&autoload); err != nil {
			fatal("failed to start server %q", err)
		}
		select {}
	},
}

// keepLinks keeps the command links in step with the vault, as bwv links
// does, after every sync, the first included, and returns the reconciliation
// to run on demand. It cannot stop the server: what goes wrong is logged.
func keepLinks(b *bitw.Bwv) func() {
	self, err := os.Executable()
	if err != nil {
		log.Printf("[ERROR] links will not follow the vault: cannot find bwv itself: %v", err)
		return func() {}
	}
	r, err := links.NewReconciler(self, func() ([]types.Grant, error) { return b.Access("") }, log.Printf)
	if err != nil {
		log.Printf("[ERROR] links will not follow the vault: %v", err)
		return func() {}
	}
	b.OnSync(r.Reconcile)
	return r.Reconcile
}

func init() {
	rootCmd.AddCommand(serveCmd)

	serveCmd.Flags().BoolVarP(&serve.Autoload, "autoload", "A", false, "Autoload elements from the vault")
	serveCmd.Flags().BoolVar(&serve.PublishEnv, "publish-env", false, "Publish exported vault values into the systemd user manager environment")
	serveCmd.Flags().StringVar(&serve.SecretsTarget, "secrets-target", session.DefaultTarget, "Unit to try-restart when published values rotate")
}
