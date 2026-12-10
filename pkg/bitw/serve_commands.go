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
	"github.com/notapipeline/bwv/v2/pkg/oidc"
	"github.com/notapipeline/bwv/v2/pkg/types"
)

// Env returns the environment the vault's command fields give command.
func (s *Daemon) Env(command string) (map[string]string, error) {
	return s.Bwv.Env(command)
}

// Access lists what the vault's command fields grant, without values.
func (s *Daemon) Access(command string) ([]types.Grant, error) {
	return s.Bwv.Access(command)
}

// OIDC lists the commands the vault's oidc fields name.
func (s *Daemon) OIDC() ([]string, error) {
	return s.Bwv.OIDC()
}

// ConnectorRules lists the Dex connector rules the vault's oidc-connector
// fields give, in vault order.
func (s *Daemon) ConnectorRules() (oidc.ConnectorRules, error) {
	return s.Bwv.ConnectorRules()
}
