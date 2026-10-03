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
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/notapipeline/bwv/v2/pkg/transport"
	"github.com/notapipeline/bwv/v2/pkg/types"
)

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return &buf
}

// Attachment downloads go to pre-signed URLs: the query string is a bearer
// credential and must never reach the log.
func TestDecryptUrlNeverLogsTheSignature(t *testing.T) {
	b := newTestBwv(t)
	withClient(t, &transport.MockHttpClient{Responses: []transport.MockHttpResponse{
		{Code: 200, Body: []byte("short")},
	}})
	logs := captureLog(t)

	signed := "https://blob.example.com/attachments/abc?sv=1&sig=SECRETSIG"
	_, err := NewDecryptedCipher(b).DecryptUrl(&types.Attachment{URL: signed}, 99, nil)
	if err == nil {
		t.Fatal("DecryptUrl() = nil error for a truncated download")
	}
	if strings.Contains(logs.String(), "SECRETSIG") || strings.Contains(err.Error(), "SECRETSIG") {
		t.Errorf("signature leaked:\nlog: %s\nerr: %v", logs.String(), err)
	}
	if !strings.Contains(logs.String(), "https://blob.example.com/attachments/abc") {
		t.Errorf("log should still name the attachment's location:\n%s", logs.String())
	}
}

func TestRedactURLError(t *testing.T) {
	err := redactErr(&url.Error{Op: "Get", URL: "https://blob.example.com/a?sig=SECRETSIG", Err: errors.New("timeout")})
	if strings.Contains(err.Error(), "SECRETSIG") {
		t.Errorf("redactErr() = %v, still carries the signature", err)
	}
}
