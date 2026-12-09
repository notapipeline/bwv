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
	"io"
	"log"
	"os"
	"strings"

	"github.com/godbus/dbus/v5"
	"github.com/notapipeline/bwv/v2/pkg/oidc"
)

// exitHost is bwv started by the browser as its native messaging host. It
// serves the extension until the browser closes stdin.
func exitHost(_ string, args []string) {
	out := guardStdout()
	log.SetOutput(os.Stderr)
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		fmt.Fprintf(os.Stderr, "bwv-oidc-host: could not connect to the session bus: %v\n", err)
		os.Exit(1)
	}
	err = runHost(conn, oidc.HostBusName, args, os.Stdin, out, os.Stderr)
	if cerr := conn.Close(); cerr != nil {
		fmt.Fprintf(os.Stderr, "bwv-oidc-host: could not close the bus connection: %v\n", cerr)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "bwv-oidc-host: %v\n", err)
		os.Exit(1)
	}
	os.Exit(0)
}

// guardStdout points os.Stdout at stderr, so nothing but the host's own
// messages can reach the browser, and returns the real stdout for them.
func guardStdout() *os.File {
	out := os.Stdout
	os.Stdout = os.Stderr
	return out
}

// runHost serves the extension on in and out as name on conn - args are what
// the browser started the host with, its caller's origin among them - and
// gives the name up once the browser leaves.
func runHost(conn *dbus.Conn, name string, args []string, in io.Reader, out, logs io.Writer) error {
	logger := log.New(logs, "bwv-oidc-host: ", log.LstdFlags)
	logger.Printf("started by %s", strings.Join(args, " "))

	h := oidc.NewHost(out, logger.Printf)
	if err := h.Export(conn); err != nil {
		return err
	}
	if err := oidc.Claim(conn, name); err != nil {
		return err
	}
	err := h.Serve(in)
	if _, rerr := conn.ReleaseName(name); rerr != nil {
		logger.Printf("could not release %s: %v", name, rerr)
	}
	return err
}
