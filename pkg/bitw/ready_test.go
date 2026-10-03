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
package bitw

import (
	"bytes"
	"errors"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/notapipeline/bwv/pkg/config"
)

func notifySocket(t *testing.T) *net.UnixConn {
	t.Helper()
	path := filepath.Join(t.TempDir(), "notify")
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	t.Setenv("NOTIFY_SOCKET", path)
	return conn
}

func readNotify(t *testing.T, conn *net.UnixConn) (string, bool) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil {
		return "", false
	}
	return string(buf[:n]), true
}

func TestReadyWaitsForHook(t *testing.T) {
	conn := notifySocket(t)

	s := &HttpServer{Ready: func() error { return errors.New("bus down") }}
	if err := s.ready(); err == nil {
		t.Fatal("ready() = nil, want the hook's error")
	}
	if msg, ok := readNotify(t, conn); ok {
		t.Fatalf("notified %q although the hook failed", msg)
	}

	s.Ready = func() error { return nil }
	if err := s.ready(); err != nil {
		t.Fatalf("ready() = %v", err)
	}
	if msg, _ := readNotify(t, conn); msg != "READY=1" {
		t.Fatalf("notified %q, want READY=1", msg)
	}
}

func TestReadyReportsNotifyFailure(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", filepath.Join(t.TempDir(), "absent"))
	if err := (&HttpServer{}).ready(); err == nil {
		t.Fatal("ready() = nil, want the sd_notify error")
	}
}

func TestWaitForCredentialsPollsUntilTheStoreUnlocks(t *testing.T) {
	conn := notifySocket(t)

	origSecrets, origPoll := config.GetSecrets, credentialPoll
	t.Cleanup(func() { config.GetSecrets, credentialPoll = origSecrets, origPoll })
	credentialPoll = time.Millisecond

	polls := 0
	config.GetSecrets = func(bool) map[string][]byte {
		if polls++; polls < 3 {
			return map[string][]byte{"BW_CLIENTID": {}, "BW_CLIENTSECRET": {}}
		}
		return map[string][]byte{"BW_CLIENTID": []byte("id"), "BW_CLIENTSECRET": []byte("secret")}
	}

	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	secrets, err := waitForCredentials()
	if err != nil {
		t.Fatalf("waitForCredentials() = %v", err)
	}
	if polls != 3 || string(secrets["BW_CLIENTID"]) != "id" {
		t.Fatalf("returned after %d polls with BW_CLIENTID=%q, want 3 polls and the unlocked credentials", polls, secrets["BW_CLIENTID"])
	}
	if n := strings.Count(logs.String(), "waiting"); n != 1 {
		t.Errorf("logged the wait %d times, want once:\n%s", n, logs.String())
	}
	for _, want := range []string{"STATUS=Waiting for the credential store", "STATUS=Unlocking the vault"} {
		if msg, _ := readNotify(t, conn); msg != want {
			t.Errorf("notified %q, want %q", msg, want)
		}
	}
}

func TestWaitForCredentialsReturnsAtOnceWhenReady(t *testing.T) {
	conn := notifySocket(t)
	orig := config.GetSecrets
	t.Cleanup(func() { config.GetSecrets = orig })
	config.GetSecrets = func(bool) map[string][]byte {
		return map[string][]byte{"BW_PASSWORD": []byte("pw"), "BW_EMAIL": []byte("me@example.com")}
	}

	if _, err := waitForCredentials(); err != nil {
		t.Fatal(err)
	}
	if msg, ok := readNotify(t, conn); ok {
		t.Errorf("notified %q for a store that was already unlocked", msg)
	}
}
