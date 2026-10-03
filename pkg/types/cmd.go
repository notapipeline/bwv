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
package types

type ServeCmd struct {
	Autoload      bool
	PublishEnv    bool
	SecretsTarget string
}

type ClientCmd struct {
	Debug  bool
	Quiet  bool
	Output string
}

type VaultItem struct {
	Path        string
	Fields      []string
	Parameters  []string
	Attachments []string
	Notes       bool
	SecureNotes bool
}

// Query selects what a lookup returns from the items matching a path. Empty, it
// returns the items whole.
type Query struct {
	Properties  []string
	Fields      []string
	Attachments []string

	// SecureNotes restricts the matches to secure notes.
	SecureNotes bool
}
