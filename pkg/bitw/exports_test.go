/*
 *   Copyright 2025 Martin Proffitt <mproffitt@choclab.net>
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
	"context"
	"errors"
	"maps"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/notapipeline/bwv/v2/pkg/transport"
	"github.com/notapipeline/bwv/v2/pkg/types"
)

// noNetwork fails the test on any request: building the export map must never
// download attachments.
type noNetwork struct{ t *testing.T }

func (n noNetwork) Post(context.Context, string, any, any) error { return n.fail() }
func (n noNetwork) Get(context.Context, string, any) error       { return n.fail() }
func (n noNetwork) DoWithBackoff(context.Context, *http.Request, any) error {
	return n.fail()
}
func (n noNetwork) fail() error {
	n.t.Error("unexpected network call")
	return errors.New("no network")
}

func withClient(t *testing.T, c transport.HttpClient) {
	t.Helper()
	orig := transport.DefaultHttpClient
	t.Cleanup(func() { transport.DefaultHttpClient = orig })
	transport.DefaultHttpClient = c
}

func exportSecret(t *testing.T, b *Bwv, id, name string, login *types.Login, fields map[string]string) types.Secret {
	t.Helper()
	s := types.Secret{
		Type:  types.CipherLogin,
		ID:    uuid.MustParse(id),
		Name:  encrypt(t, b, name),
		Login: login,
	}
	for k, v := range fields {
		s.Fields = append(s.Fields, types.Field{Name: encrypt(t, b, k), Value: encrypt(t, b, v)})
	}
	return s
}

func TestExportsMapsFieldsToVariables(t *testing.T) {
	b := newTestBwv(t)
	withClient(t, noNetwork{t})

	attachment := encrypt(t, b, "id_ed25519")
	github := exportSecret(t, b, "11111111-1111-1111-1111-111111111111", "github.com",
		&types.Login{Password: encrypt(t, b, "pw-github")},
		map[string]string{
			"full-access-token": "tok-github",
			"export":            "GITHUB_TOKEN:full-access-token, OPSCTL_GITHUB_TOKEN:full-access-token,GH_PASSWORD:password",
		})
	github.Attachments = []types.Attachment{{ID: "a1", FileName: &attachment}}

	b.Secrets.Data = &types.DataFile{Sync: types.SyncData{Secrets: []types.Secret{
		github,
		exportSecret(t, b, "22222222-2222-2222-2222-222222222222", "unexported", nil,
			map[string]string{"token": "tok-other"}),
	}}}

	env, err := b.Exports()
	if err != nil {
		t.Fatalf("Exports() error = %v", err)
	}
	want := map[string]string{
		"GITHUB_TOKEN":        "tok-github",
		"OPSCTL_GITHUB_TOKEN": "tok-github",
		"GH_PASSWORD":         "pw-github",
	}
	if !maps.Equal(env, want) {
		t.Errorf("Exports() exported %v, want %v", keys(env), keys(want))
	}
}

func TestExportsReportsBadMappingsWithoutLeakingValues(t *testing.T) {
	b := newTestBwv(t)
	withClient(t, noNetwork{t})

	b.Secrets.Data = &types.DataFile{Sync: types.SyncData{Secrets: []types.Secret{
		exportSecret(t, b, "11111111-1111-1111-1111-111111111111", "first", nil, map[string]string{
			"token":  "tok-first",
			"export": "GOOD:token,NOCOLON,1BAD:token,MISSING:nofield,SHARED:token",
		}),
		exportSecret(t, b, "22222222-2222-2222-2222-222222222222", "second", nil, map[string]string{
			"token":  "tok-second",
			"export": "SHARED:token",
		}),
	}}}

	env, err := b.Exports()
	if err == nil {
		t.Fatal("Exports() error = nil, want the bad mappings reported")
	}
	for _, want := range []string{"NOCOLON", "1BAD", "MISSING", "SHARED"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "tok-") {
		t.Errorf("error leaks a secret value: %q", err)
	}
	if env["GOOD"] != "tok-first" || env["SHARED"] != "tok-first" {
		t.Errorf("valid mappings not exported: got %v", keys(env))
	}
	for _, k := range []string{"1BAD", "MISSING"} {
		if _, ok := env[k]; ok {
			t.Errorf("invalid mapping %q exported", k)
		}
	}
}

// TestReauthAndSyncWithoutAutoloader covers serve without --autoload: the
// server hands Bwv a pointer to a nil channel, which must neither block the
// refresh loop nor stop the sync hook firing.
func TestReauthAndSyncWithoutAutoloader(t *testing.T) {
	withClient(t, &transport.MockHttpClient{Responses: []transport.MockHttpResponse{
		{Code: 200, Body: []byte(`{"Profile":{"Key":"` + testUserKey + `"}}`)},
	}})

	b := newTestBwv(t)
	b.lr = &types.LoginResponse{}
	var unset chan bool
	b.SetAutoload(&unset)
	synced := make(chan struct{}, 1)
	b.OnSync(func() { synced <- struct{}{} })

	returned := make(chan struct{})
	go func() {
		b.reauthAndSync(make(chan bool, 1), false)
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("reauthAndSync blocked on the unset autoload channel")
	}
	select {
	case <-synced:
	default:
		t.Fatal("sync hook did not fire")
	}
}

func keys(m map[string]string) []string {
	var k []string
	for name := range m {
		k = append(k, name)
	}
	return k
}
