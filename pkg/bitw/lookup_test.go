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
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/notapipeline/bwv/pkg/config"
	"github.com/notapipeline/bwv/pkg/transport"
	"github.com/notapipeline/bwv/pkg/types"
	"github.com/notapipeline/bwv/testdata"
)

// newSyncedServer returns a server whose vault is unlocked and synced from
// testdata.
func newSyncedServer(t *testing.T) *HttpServer {
	t.Helper()
	teardown := setupSuite(t)
	t.Cleanup(func() { teardown(t) })

	data := testdata.New()
	transport.DefaultHttpClient = &transport.MockHttpClient{
		Responses: []transport.MockHttpResponse{
			{Code: http.StatusOK, Body: data.LoginResponse},
			{Code: http.StatusOK, Body: data.SyncResponse},
			{Code: http.StatusOK, Body: data.AttachmentLookupResponse},
			{Code: http.StatusOK, Body: data.Attachment},
		},
	}
	config.GetSecrets = func(bool) map[string][]byte {
		return map[string][]byte{
			"BW_CLIENTID":     []byte("mockid"),
			"BW_CLIENTSECRET": []byte("mocktoken"),
			"BW_PASSWORD":     []byte("masterpw"),
			"BW_EMAIL":        []byte("email@example.com"),
		}
	}

	cnf := config.New()
	if err := cnf.Load(config.ConfigModeServer); err != nil {
		t.Fatal(err)
	}
	server := NewHttpServer(cnf)
	if _, err := server.Bwv.Setup(); err != nil {
		t.Fatal(err)
	}
	return server
}

func TestLookup(t *testing.T) {
	tests := []struct {
		name  string
		path  string
		query types.Query
		want  string
	}{
		{
			name: "full secret",
			path: "mockfolder/testkey",
			want: `{"message":[{` +
				`"type":1,"id":"7501cb8e-2adc-4941-9758-8b09b95637ac",` +
				`"revision_date":"2022-10-01T18:15:30.6666667Z",` +
				`"name":"testkey","fields":{"example":"value"},` +
				`"folder_id":"79477330-c18a-42e5-aad5-9e9f1327b355",` +
				`"username":"testuser","password":"password","attachments":{}}]}`,
		},
		{
			name:  "single field",
			path:  "mockfolder/testkey",
			query: types.Query{Fields: []string{"example"}},
			want:  `{"message":{"value":"value"}}`,
		},
		{
			name:  "single property",
			path:  "mockfolder/testkey",
			query: types.Query{Properties: []string{"username"}},
			want:  `{"message":{"value":"testuser"}}`,
		},
		{
			name:  "fields and properties",
			path:  "mockfolder/testkey",
			query: types.Query{Fields: []string{"example"}, Properties: []string{"username", "password"}},
			want:  `{"message":{"example":"value","password":"password","username":"testuser"}}`,
		},
		{
			name:  "attachment",
			path:  "mockfolder/some-cipher-with-attachment",
			query: types.Query{Attachments: []string{"filename.unc"}},
			want:  `{"message":{"value":"` + base64.StdEncoding.EncodeToString(testdata.New().AttachmentDecrypted) + `"}}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := newSyncedServer(t)

			got, err := server.Lookup(tt.path, tt.query)
			if err != nil {
				t.Fatalf("Lookup() = %v", err)
			}
			b, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			if string(b) != tt.want {
				t.Errorf("Lookup() = %s, want %s", b, tt.want)
			}
		})
	}
}

func TestLookupNotFound(t *testing.T) {
	for _, tt := range []struct {
		name  string
		path  string
		query types.Query
	}{
		{"no such path", "nothing", types.Query{}},
		{"no secure notes at the path", "mockfolder/testkey", types.Query{SecureNotes: true}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := newSyncedServer(t)
			if _, err := server.Lookup(tt.path, tt.query); !errors.Is(err, types.ErrNotFound) {
				t.Fatalf("Lookup() = %v, want ErrNotFound", err)
			}
		})
	}
}
