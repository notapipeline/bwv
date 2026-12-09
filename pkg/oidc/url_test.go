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

import "testing"

func TestIsLoginURL(t *testing.T) {
	for _, tt := range []struct {
		url  string
		want bool
	}{
		{"http://127.0.0.1:40123/3f0c9a2e", true},
		{"http://127.8.9.10/x", true},
		{"http://localhost:8000/login", true},
		{"http://LOCALHOST:8000/login", true},
		{"http://[::1]:8000/login", true},
		{"https://dex.example.com/auth?client_id=x&redirect_uri=http%3A%2F%2Flocalhost%3A8000%2Fcallback&state=s", true},
		{"https://dex.example.com/auth?redirect_uri=http%3A%2F%2F127.0.0.1%3A8000%2Fcallback", true},
		{"https://dex.example.com/auth?redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback", false},
		{"https://example.com/", false},
		{"https://localhost.example.com/", false},
		{"http://128.0.0.1/", false},
		{"file:///etc/passwd", false},
		{"ftp://127.0.0.1/", false},
		{"/relative", false},
		{"127.0.0.1:8000", false},
		{"", false},
		{"https://dex.example.com/auth?redirect_uri=javascript%3Alocalhost", false},
	} {
		if got := IsLoginURL(tt.url); got != tt.want {
			t.Errorf("IsLoginURL(%q) = %v, want %v", tt.url, got, tt.want)
		}
	}
}

func TestRedactKeepsNoQuery(t *testing.T) {
	for in, want := range map[string]string{
		"https://teleport.example.com/v1/webapi/github/callback?code=secret&state=s": "https://teleport.example.com/v1/webapi/github/callback",
		"http://127.0.0.1:40123/3f0c9a2e#frag":                                       "http://127.0.0.1:40123/3f0c9a2e",
		"http://user:pw@127.0.0.1/x":                                                 "http://127.0.0.1/x",
		"::not a url":                                                                "(unparsable URL)",
	} {
		if got := Redact(in); got != want {
			t.Errorf("Redact(%q) = %q, want %q", in, got, want)
		}
	}
}
