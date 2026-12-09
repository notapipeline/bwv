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
package types

// Grant is one variable a vault item gives a command through its command
// field. It never carries the value.
type Grant struct {
	// Command is the name the command is run as: glab, or glab@work.
	Command string `json:"command"`
	// Variable is the environment variable the command receives.
	Variable string `json:"variable"`
	// Item and ItemID name the vault item the value comes from.
	Item   string `json:"item"`
	ItemID string `json:"item_id"`
	// Source is the property or custom field the value is read from.
	Source string `json:"source"`
	// Problem says why the grant cannot be served; empty when it can.
	Problem string `json:"problem,omitempty"`
}
