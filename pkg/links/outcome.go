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
// Package links keeps directories of links to bwv: the link directory, one
// link per command the vault names, and the sign-in handler directory.
package links

// Outcome is what was done with one file.
type Outcome int

const (
	Created Outcome = iota
	Kept
	Skipped
	Removed
	Updated
)

func (o Outcome) String() string {
	return [...]string{"created", "kept", "skipped", "removed", "updated"}[o]
}
