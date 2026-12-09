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

// Package session is bwv on the session bus: it serves the vault to the user's
// own processes, and publishes vault values into the systemd user manager's
// environment so units and shells start with their tokens without asking.
package session

import (
	"encoding/json"
	"errors"
	"log"

	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/introspect"
	"github.com/notapipeline/bwv/v2/pkg/types"
)

// argIn and argOut are the directions of a method's introspected args.
const (
	argIn  = "in"
	argOut = "out"
)

// commandVault answers Env and Access.
type commandVault interface {
	// Env is the environment the vault's command fields give command.
	Env(command string) (map[string]string, error)
	// Access lists those grants without values, for command or for all.
	Access(command string) ([]types.Grant, error)
}

// methods are the service's D-Bus methods.
func (s *Service) methods() map[string]any {
	return map[string]any{
		"Get": s.get, "Env": s.env, "Access": s.access,
		"OIDC": s.oidcCommands, "Login": s.login,
	}
}

// methodIntrospection describes the methods to introspection.
var methodIntrospection = []introspect.Method{{
	Name: "Get",
	Args: []introspect.Arg{
		{Name: "path", Type: "s", Direction: argIn},
		{Name: "properties", Type: "as", Direction: argIn},
		{Name: "fields", Type: "as", Direction: argIn},
		{Name: "attachments", Type: "as", Direction: argIn},
		{Name: "securenotes", Type: "b", Direction: argIn},
		{Name: "response", Type: "s", Direction: argOut},
	},
}, {
	Name: "Env",
	Args: []introspect.Arg{
		{Name: "command", Type: "s", Direction: argIn},
		{Name: "environment", Type: "a{ss}", Direction: argOut},
	},
}, {
	Name: "Access",
	Args: []introspect.Arg{
		{Name: "command", Type: "s", Direction: argIn},
		{Name: "grants", Type: "s", Direction: argOut},
	},
}, {
	Name: "OIDC",
	Args: []introspect.Arg{
		{Name: "commands", Type: "as", Direction: argOut},
	},
}, {
	Name: "Login",
	Args: []introspect.Arg{
		{Name: "url", Type: "s", Direction: argIn},
		{Name: "caller", Type: "s", Direction: argIn},
	},
}}

// env answers the Env method: the variables command is given. It fails with
// ErrNotFound when no cipher names command, and with ErrFailed when any of its
// variables cannot be served, so nothing is ever given in part.
func (s *Service) env(command string) (map[string]string, *dbus.Error) {
	log.Printf("[ENV] %s", command)

	env, err := s.vault.Env(command)
	if errors.Is(err, types.ErrNotFound) {
		return nil, dbus.NewError(ErrNotFound, []any{err.Error()})
	}
	if err != nil {
		log.Printf("[ERROR] %s: %v", command, err)
		return nil, dbus.NewError(ErrFailed, []any{err.Error()})
	}
	return env, nil
}

// access answers the Access method with the JSON encoded grants for command,
// or for every command when it is empty. Values are never included.
func (s *Service) access(command string) (string, *dbus.Error) {
	log.Printf("[ACCESS] %s", command)

	grants, err := s.vault.Access(command)
	if err != nil {
		return "", dbus.NewError(ErrFailed, []any{err.Error()})
	}
	if grants == nil {
		grants = []types.Grant{}
	}
	b, err := json.Marshal(grants)
	if err != nil {
		return "", dbus.NewError(ErrFailed, []any{err.Error()})
	}
	return string(b), nil
}
