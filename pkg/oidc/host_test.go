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
package oidc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

const loginURL = "http://127.0.0.1:40123/3f0c9a2e"

// extension stands in for the browser: it reads the host's messages from the
// host's stdout and answers each follow with answer, on the host's stdin.
type extension struct {
	toHost   *io.PipeWriter
	mu       sync.Mutex
	received []followMessage
}

func (e *extension) send(t *testing.T, v any) {
	t.Helper()
	if err := writeMessage(e.toHost, v); err != nil {
		t.Errorf("extension could not write: %v", err)
	}
}

// startHost runs a host against a stand-in extension whose answer decides each
// result; a nil answer leaves follows unanswered.
func startHost(t *testing.T, answer func(followMessage) *incoming) (*Host, *extension, *strings.Builder, chan error) {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	var (
		logs   strings.Builder
		logMu  sync.Mutex
		ext    = &extension{toHost: inW}
		served = make(chan error, 1)
	)
	h := NewHost(outW, func(format string, args ...any) {
		logMu.Lock()
		defer logMu.Unlock()
		fmt.Fprintf(&logs, format+"\n", args...)
	})
	go func() { served <- h.Serve(inR) }()
	go func() {
		for {
			body, err := readMessage(outR)
			if err != nil {
				return
			}
			var m followMessage
			if err := json.Unmarshal(body, &m); err != nil {
				t.Errorf("host wrote a message that is not JSON: %q", body)
				return
			}
			ext.mu.Lock()
			ext.received = append(ext.received, m)
			ext.mu.Unlock()
			if r := answer(m); r != nil {
				go ext.send(t, r)
			}
		}
	}()
	t.Cleanup(func() {
		_ = inW.Close()
		_ = outR.Close()
	})
	return h, ext, &logs, served
}

func TestFollowSendsTheURLAndReturnsItsResult(t *testing.T) {
	h, ext, _, _ := startHost(t, func(m followMessage) *incoming {
		return &incoming{Type: "result", ID: m.ID, OK: true, Detail: "signed in"}
	})
	ok, detail, err := h.Follow(context.Background(), loginURL)
	if err != nil || !ok || detail != "signed in" {
		t.Fatalf("Follow() = %v, %q, %v; want true, \"signed in\", nil", ok, detail, err)
	}
	ext.mu.Lock()
	defer ext.mu.Unlock()
	if len(ext.received) != 1 || ext.received[0].Type != "follow" || ext.received[0].URL != loginURL || ext.received[0].ID == "" {
		t.Errorf("extension received %+v, want one follow of %s with an id", ext.received, loginURL)
	}
}

func TestConcurrentFollowsAreMatchedByID(t *testing.T) {
	var (
		mu    sync.Mutex
		held  []followMessage
		ready = make(chan struct{})
	)
	h, ext, _, _ := startHost(t, func(m followMessage) *incoming {
		mu.Lock()
		defer mu.Unlock()
		held = append(held, m)
		if len(held) == 2 {
			close(ready)
		}
		return nil
	})
	go func() {
		<-ready
		mu.Lock()
		defer mu.Unlock()
		// Answer in reverse order, each with its own URL as the detail.
		for i := len(held) - 1; i >= 0; i-- {
			ext.send(t, incoming{Type: "result", ID: held[i].ID, OK: i == 0, Detail: held[i].URL})
		}
	}()

	urls := []string{loginURL + "/a", loginURL + "/b"}
	var wg sync.WaitGroup
	for _, u := range urls {
		wg.Add(1)
		go func(u string) {
			defer wg.Done()
			_, detail, err := h.Follow(context.Background(), u)
			if err != nil || detail != u {
				t.Errorf("Follow(%s) = %q, %v; want its own result", u, detail, err)
			}
		}(u)
	}
	wg.Wait()
}

func TestFollowGivesUpWhenItsContextExpires(t *testing.T) {
	h, _, _, _ := startHost(t, func(followMessage) *incoming { return nil })
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, _, err := h.Follow(ctx, loginURL); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Follow() error = %v, want context.DeadlineExceeded", err)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.pending) != 0 {
		t.Errorf("an expired follow is still pending")
	}
}

func TestFollowFailsOnceTheBrowserIsGone(t *testing.T) {
	h, ext, _, served := startHost(t, func(followMessage) *incoming { return nil })
	done := make(chan error, 1)
	go func() {
		_, _, err := h.Follow(context.Background(), loginURL)
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	if err := ext.toHost.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-served; err != nil {
		t.Errorf("Serve() on stdin closing = %v, want nil", err)
	}
	if err := <-done; !errors.Is(err, ErrBrowserGone) {
		t.Errorf("pending Follow() error = %v, want ErrBrowserGone", err)
	}
	if _, _, err := h.Follow(context.Background(), loginURL); !errors.Is(err, ErrBrowserGone) {
		t.Errorf("Follow() after the browser left error = %v, want ErrBrowserGone", err)
	}
}

func TestFollowRefusesWhatIsNotASignIn(t *testing.T) {
	h, ext, _, _ := startHost(t, func(followMessage) *incoming { return nil })
	if _, _, err := h.Follow(context.Background(), "https://bank.example.com/transfer?to=me"); err == nil {
		t.Error("Follow() of a URL that is not a sign-in returned no error")
	}
	time.Sleep(20 * time.Millisecond)
	ext.mu.Lock()
	defer ext.mu.Unlock()
	if len(ext.received) != 0 {
		t.Errorf("extension was asked to follow %+v", ext.received)
	}
}

func TestHelloAndNoiseAreLoggedNotWritten(t *testing.T) {
	var (
		out  bytes.Buffer
		logs strings.Builder
		in   bytes.Buffer
	)
	for _, m := range []string{`{"type":"hello","version":"0.1.0"}`, `not json`, `{"type":"result","id":"nobody"}`, `{"type":"surprise"}`} {
		in.Write(frame(m))
	}
	h := NewHost(&out, func(format string, args ...any) { fmt.Fprintf(&logs, format+"\n", args...) })
	if err := h.Serve(&in); err != nil {
		t.Fatalf("Serve() error = %v", err)
	}
	if out.Len() != 0 {
		t.Errorf("host wrote %q to stdout; it may only write its own messages", out.Bytes())
	}
	for _, want := range []string{"0.1.0", "not JSON", "nobody", "surprise"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("logs do not mention %q:\n%s", want, logs.String())
		}
	}
}

func TestServeStopsOnABrokenFrame(t *testing.T) {
	h := NewHost(io.Discard, func(string, ...any) {})
	if err := h.Serve(bytes.NewReader(frame(`{"type":"hello"}`)[:6])); err == nil {
		t.Error("Serve() of a truncated frame returned no error")
	}
}

func TestStdoutCarriesOnlyFrames(t *testing.T) {
	inR, inW := io.Pipe()
	var (
		mu  sync.Mutex
		out bytes.Buffer
	)
	h := NewHost(writerFunc(func(p []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		return out.Write(p)
	}), func(string, ...any) {})
	go func() { _ = h.Serve(inR) }()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	for i := 0; i < 3; i++ {
		_, _, _ = h.Follow(ctx, loginURL)
	}
	_ = inW.Close()

	mu.Lock()
	defer mu.Unlock()
	r := bytes.NewReader(out.Bytes())
	for {
		body, err := readMessage(r)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("stdout is not a sequence of frames: %v", err)
		}
		var m followMessage
		if err := json.Unmarshal(body, &m); err != nil || m.Type != "follow" {
			t.Errorf("stdout carried %q", body)
		}
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func sessionBus(t *testing.T) *dbus.Conn {
	t.Helper()
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		t.Skipf("no session bus: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func TestFollowOverTheBus(t *testing.T) {
	h, _, _, _ := startHost(t, func(m followMessage) *incoming {
		return &incoming{Type: "result", ID: m.ID, OK: false, Detail: "https://github.com/login"}
	})
	var (
		conn   = sessionBus(t)
		client = sessionBus(t)
	)
	if err := h.Export(conn); err != nil {
		t.Fatal(err)
	}
	var (
		ok     bool
		detail string
	)
	obj := client.Object(conn.Names()[0], HostPath)
	if err := obj.Call(HostInterface+".Follow", 0, loginURL).Store(&ok, &detail); err != nil {
		t.Fatal(err)
	}
	if ok || detail != "https://github.com/login" {
		t.Errorf("Follow over the bus = %v, %q", ok, detail)
	}
	if err := obj.Call(HostInterface+".Follow", 0, "https://example.com/").Err; err == nil {
		t.Error("Follow over the bus of a URL that is not a sign-in returned no error")
	}
}

func TestClaimLetsTheLatestBrowserWin(t *testing.T) {
	var (
		first  = sessionBus(t)
		second = sessionBus(t)
		name   = fmt.Sprintf("io.github.notapipeline.Bwv.OIDCHostTest.p%d", time.Now().UnixNano())
	)
	if err := Claim(first, name); err != nil {
		t.Fatal(err)
	}
	if err := Claim(second, name); err != nil {
		t.Fatal(err)
	}
	var owner string
	if err := first.BusObject().Call("org.freedesktop.DBus.GetNameOwner", 0, name).Store(&owner); err != nil {
		t.Fatal(err)
	}
	if owner != second.Names()[0] {
		t.Errorf("%s is owned by %s, want the latest claimant %s", name, owner, second.Names()[0])
	}
}
