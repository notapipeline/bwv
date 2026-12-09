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
	"fmt"
	"log"
	"maps"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/introspect"
	"github.com/godbus/dbus/v5/prop"
	"github.com/notapipeline/bwv/v2/pkg/types"
)

const (
	BusName    = "io.github.notapipeline.Bwv"
	ObjectPath = dbus.ObjectPath("/io/github/notapipeline/Bwv")
	Interface  = "io.github.notapipeline.Bwv"

	// ErrNotFound and ErrFailed are the D-Bus error names Get and Env fail
	// with.
	ErrNotFound = Interface + ".Error.NotFound"
	ErrFailed   = Interface + ".Error.Failed"

	// GenerationVar carries the Generation the published environment belongs
	// to, so anything inheriting it can tell whether its tokens are current.
	GenerationVar = "BWV_GENERATION"

	// ExportsVar lists, comma-separated, the variables the vault exported, so
	// a shell can import exactly those from the user manager on a rotation.
	ExportsVar = "BWV_EXPORTS"

	// DefaultTarget is restarted on rotation; consumers join it with PartOf=.
	DefaultTarget = "bwv-secrets.target"

	// argIn and argOut are the directions of a method's introspected args.
	argIn  = "in"
	argOut = "out"
)

// Vault answers Get, Env and Access.
type Vault interface {
	Lookup(path string, q types.Query) (types.SecretResponse, error)
	// Env is the environment the vault's command fields give command.
	Env(command string) (map[string]string, error)
	// Access lists those grants without values, for command or for all.
	Access(command string) ([]types.Grant, error)
}

// manager is the slice of org.freedesktop.systemd1.Manager the service uses.
type manager interface {
	UnsetAndSetEnvironment(unset, set []string) error
	TryRestartUnit(name string) error
}

type systemdManager struct{ obj dbus.BusObject }

func (m systemdManager) UnsetAndSetEnvironment(unset, set []string) error {
	return m.obj.Call("org.freedesktop.systemd1.Manager.UnsetAndSetEnvironment", 0, unset, set).Err
}

func (m systemdManager) TryRestartUnit(name string) error {
	return m.obj.Call("org.freedesktop.systemd1.Manager.TryRestartUnit", 0, name, "replace").Err
}

// Service is the bwv object on the session bus: the Get method, the
// Generation property and the SecretsRotated signal.
type Service struct {
	mu        sync.Mutex
	conn      *dbus.Conn
	vault     Vault
	manager   manager
	props     *prop.Properties
	target    string
	published map[string]string
}

// NewService exports the bwv object on conn, restarting target on rotation. It
// does not claim BusName: call Claim once the service is ready to be found.
func NewService(conn *dbus.Conn, vault Vault, target string) (*Service, error) {
	return newService(conn, vault, systemdManager{conn.Object("org.freedesktop.systemd1", "/org/freedesktop/systemd1")}, target)
}

// Claim takes BusName on conn, failing if another bwv holds it.
func Claim(conn *dbus.Conn) error {
	reply, err := conn.RequestName(BusName, dbus.NameFlagDoNotQueue)
	if err != nil {
		return fmt.Errorf("could not request %s: %w", BusName, err)
	}
	if reply != dbus.RequestNameReplyPrimaryOwner {
		return fmt.Errorf("%s is already owned, is another bwv running?", BusName)
	}
	return nil
}

func newService(conn *dbus.Conn, vault Vault, m manager, target string) (*Service, error) {
	s := &Service{conn: conn, vault: vault, manager: m, target: target}

	// Seeded from the clock so a restarted bwv never repeats a generation a
	// shell has already seen.
	props, err := prop.Export(conn, ObjectPath, prop.Map{Interface: {
		"Generation": {Value: uint64(time.Now().UnixNano()), Emit: prop.EmitTrue},
	}})
	if err != nil {
		return nil, fmt.Errorf("could not export properties: %w", err)
	}
	s.props = props

	if err = conn.ExportMethodTable(map[string]any{"Get": s.get, "Env": s.env, "Access": s.access}, ObjectPath, Interface); err != nil {
		return nil, fmt.Errorf("could not export methods: %w", err)
	}

	node := &introspect.Node{
		Name: string(ObjectPath),
		Interfaces: []introspect.Interface{
			introspect.IntrospectData,
			prop.IntrospectData,
			{
				Name: Interface,
				Methods: []introspect.Method{{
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
				}},
				Properties: props.Introspection(Interface),
				Signals: []introspect.Signal{{
					Name: "SecretsRotated",
					Args: []introspect.Arg{{Name: "generation", Type: "t"}},
				}},
			},
		},
	}
	if err = conn.Export(introspect.NewIntrospectable(node), ObjectPath, "org.freedesktop.DBus.Introspectable"); err != nil {
		return nil, fmt.Errorf("could not export introspection: %w", err)
	}
	return s, nil
}

// get answers the Get method with the JSON encoded response for path.
func (s *Service) get(path string, properties, fields, attachments []string, secureNotes bool) (string, *dbus.Error) {
	q := types.Query{Properties: properties, Fields: fields, Attachments: attachments, SecureNotes: secureNotes}
	log.Printf("[GET] %s %+v", path, q)

	response, err := s.vault.Lookup(path, q)
	if errors.Is(err, types.ErrNotFound) {
		return "", dbus.NewError(ErrNotFound, []any{err.Error()})
	}
	if err != nil {
		log.Printf("[ERROR] %s: %v", path, err)
		return "", dbus.NewError(ErrFailed, []any{err.Error()})
	}

	b, err := json.Marshal(response)
	if err != nil {
		return "", dbus.NewError(ErrFailed, []any{err.Error()})
	}
	return string(b), nil
}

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

// Publish sets env, plus GenerationVar and ExportsVar, in the user manager, unsetting
// variables no longer exported. Every change after the first publish is a
// rotation: Generation is bumped, SecretsRotated emitted and the target
// restarted. A failed publish leaves the published state alone, so the next
// call retries it.
func (s *Service) Publish(env map[string]string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.published != nil && maps.Equal(env, s.published) {
		return nil
	}

	startup := s.published == nil
	generation := s.props.GetMust(Interface, "Generation").(uint64)
	if !startup {
		generation++
	}

	var unset, names []string
	for k := range s.published {
		if _, ok := env[k]; !ok {
			unset = append(unset, k)
		}
	}
	var set []string
	for k, v := range env {
		if k == GenerationVar || k == ExportsVar {
			log.Printf("[ERROR] %s is reserved; ignoring the vault's export of it", k)
			continue
		}
		names = append(names, k)
		set = append(set, k+"="+v)
	}
	sort.Strings(unset)
	sort.Strings(names)
	set = append(set,
		fmt.Sprintf("%s=%d", GenerationVar, generation),
		ExportsVar+"="+strings.Join(names, ","))
	sort.Strings(set)

	if err := s.manager.UnsetAndSetEnvironment(unset, set); err != nil {
		return fmt.Errorf("could not set the session environment: %w", err)
	}
	s.published = maps.Clone(env)
	if startup {
		return nil
	}

	s.props.SetMust(Interface, "Generation", generation)
	return errors.Join(
		s.conn.Emit(ObjectPath, Interface+".SecretsRotated", generation),
		s.manager.TryRestartUnit(s.target),
	)
}
