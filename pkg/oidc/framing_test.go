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
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"
)

func frame(body string) []byte {
	b := binary.NativeEndian.AppendUint32(nil, uint32(len(body)))
	return append(b, body...)
}

func TestReadMessage(t *testing.T) {
	r := bytes.NewReader(append(frame(`{"type":"hello"}`), frame(`{}`)...))
	for _, want := range []string{`{"type":"hello"}`, `{}`} {
		got, err := readMessage(r)
		if err != nil || string(got) != want {
			t.Fatalf("readMessage() = %q, %v; want %q", got, err, want)
		}
	}
	if _, err := readMessage(r); !errors.Is(err, io.EOF) {
		t.Errorf("readMessage() at the end = %v, want io.EOF", err)
	}
}

func TestReadMessageRejectsTruncatedAndOversizedFrames(t *testing.T) {
	if _, err := readMessage(bytes.NewReader(frame(`{"type":"hello"}`)[:8])); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("truncated body: error = %v, want io.ErrUnexpectedEOF", err)
	}
	if _, err := readMessage(bytes.NewReader([]byte{1, 0})); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("truncated length: error = %v, want io.ErrUnexpectedEOF", err)
	}
	huge := binary.NativeEndian.AppendUint32(nil, MaxMessage+1)
	if _, err := readMessage(bytes.NewReader(huge)); !errors.Is(err, errTooLarge) {
		t.Errorf("oversized frame: error = %v, want errTooLarge", err)
	}
}

func TestWriteMessageFramesJSON(t *testing.T) {
	var out bytes.Buffer
	if err := writeMessage(&out, followMessage{Type: "follow", ID: "1", URL: "http://127.0.0.1/x"}); err != nil {
		t.Fatal(err)
	}
	want := frame(`{"type":"follow","id":"1","url":"http://127.0.0.1/x"}`)
	if !bytes.Equal(out.Bytes(), want) {
		t.Errorf("writeMessage() wrote %q, want %q", out.Bytes(), want)
	}
}

func TestWriteMessageRefusesMoreThanOneMiB(t *testing.T) {
	var out bytes.Buffer
	err := writeMessage(&out, followMessage{Type: "follow", ID: "1", URL: "http://127.0.0.1/" + strings.Repeat("a", MaxMessage)})
	if !errors.Is(err, errTooLarge) {
		t.Errorf("writeMessage() error = %v, want errTooLarge", err)
	}
	if out.Len() != 0 {
		t.Errorf("writeMessage() wrote %d bytes of a message it refused", out.Len())
	}

	// Exactly the limit is allowed: the body, not the length prefix, counts.
	out.Reset()
	body := `{"type":"follow","id":"1","url":"` + strings.Repeat("a", MaxMessage-len(`{"type":"follow","id":"1","url":""}`)) + `"}`
	if len(body) != MaxMessage {
		t.Fatalf("fixture is %d bytes, want %d", len(body), MaxMessage)
	}
	if err := writeMessage(&out, followMessage{Type: "follow", ID: "1", URL: body[len(`{"type":"follow","id":"1","url":"`) : len(body)-2]}); err != nil {
		t.Errorf("writeMessage() of exactly 1 MiB error = %v", err)
	}
}
