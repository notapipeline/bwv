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
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

func TestRunHostServesUntilTheBrowserLeaves(t *testing.T) {
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		t.Skipf("no session bus: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	name := fmt.Sprintf("io.github.notapipeline.Bwv.OIDCHostTest.r%d", time.Now().UnixNano())

	hello := []byte(`{"type":"hello","version":"0.1.0"}`)
	in := bytes.NewReader(append(binary.NativeEndian.AppendUint32(nil, uint32(len(hello))), hello...))
	var out, logs bytes.Buffer
	if err := runHost(conn, name, []string{"chrome-extension://dblojiiidgkdmkiocedegkaldlcldbfi/"}, in, &out, &logs); err != nil {
		t.Fatalf("runHost() error = %v", err)
	}
	if out.Len() != 0 {
		t.Errorf("host wrote %q to stdout", out.Bytes())
	}
	for _, want := range []string{"chrome-extension://dblojiiidgkdmkiocedegkaldlcldbfi/", "0.1.0"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("host log does not mention %q:\n%s", want, logs.String())
		}
	}
	var has bool
	if err := conn.BusObject().Call("org.freedesktop.DBus.NameHasOwner", 0, name).Store(&has); err != nil {
		t.Fatal(err)
	}
	if has {
		t.Errorf("%s is still owned after the browser left", name)
	}
}

func TestGuardStdout(t *testing.T) {
	orig := os.Stdout
	t.Cleanup(func() { os.Stdout = orig })
	out := guardStdout()
	if out != orig || os.Stdout != os.Stderr {
		t.Errorf("guardStdout() = %v with os.Stdout %v; want the real stdout, and os.Stdout on stderr", out, os.Stdout)
	}
}
