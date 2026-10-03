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

// Package session publishes vault values into the systemd user manager's
// environment, so units and shells start with their tokens without asking the
// vault, and announces rotations on the session bus.
package session

import (
	"errors"
	"fmt"
	"log"
	"maps"
	"sort"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/introspect"
	"github.com/godbus/dbus/v5/prop"
)

const (
	BusName    = "io.github.notapipeline.Bwv"
	ObjectPath = dbus.ObjectPath("/io/github/notapipeline/Bwv")
	Interface  = "io.github.notapipeline.Bwv"

	// GenerationVar carries the Generation the published environment belongs
	// to, so anything inheriting it can tell whether its tokens are current.
	GenerationVar = "BWV_GENERATION"

	// DefaultTarget is restarted on rotation; consumers join it with PartOf=.
	DefaultTarget = "bwv-secrets.target"
)

// manager is the slice of org.freedesktop.systemd1.Manager the publisher uses.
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

// Publisher keeps the user manager's environment in step with the vault and
// serves the Generation property and SecretsRotated signal.
type Publisher struct {
	mu        sync.Mutex
	conn      *dbus.Conn
	manager   manager
	props     *prop.Properties
	target    string
	published map[string]string
}

// NewPublisher connects to the user bus and claims BusName.
func NewPublisher(target string) (*Publisher, error) {
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		return nil, fmt.Errorf("could not connect to the session bus: %w", err)
	}

	p, err := newPublisher(conn, systemdManager{conn.Object("org.freedesktop.systemd1", "/org/freedesktop/systemd1")}, target)
	if err == nil {
		err = claim(conn)
	}
	if err != nil {
		return nil, errors.Join(err, conn.Close())
	}
	return p, nil
}

func claim(conn *dbus.Conn) error {
	reply, err := conn.RequestName(BusName, dbus.NameFlagDoNotQueue)
	if err != nil {
		return fmt.Errorf("could not request %s: %w", BusName, err)
	}
	if reply != dbus.RequestNameReplyPrimaryOwner {
		return fmt.Errorf("%s is already owned, is another bwv running?", BusName)
	}
	return nil
}

func newPublisher(conn *dbus.Conn, m manager, target string) (*Publisher, error) {
	// Seeded from the clock so a restarted bwv never repeats a generation a
	// shell has already seen.
	props, err := prop.Export(conn, ObjectPath, prop.Map{Interface: {
		"Generation": {Value: uint64(time.Now().UnixNano()), Emit: prop.EmitTrue},
	}})
	if err != nil {
		return nil, fmt.Errorf("could not export properties: %w", err)
	}

	node := &introspect.Node{
		Name: string(ObjectPath),
		Interfaces: []introspect.Interface{
			introspect.IntrospectData,
			prop.IntrospectData,
			{
				Name:       Interface,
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

	return &Publisher{conn: conn, manager: m, props: props, target: target}, nil
}

// Publish sets env, plus GenerationVar, in the user manager, unsetting
// variables no longer exported. Every change after the first publish is a
// rotation: Generation is bumped, SecretsRotated emitted and the target
// restarted. A failed publish leaves the published state alone, so the next
// call retries it.
func (p *Publisher) Publish(env map[string]string) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.published != nil && maps.Equal(env, p.published) {
		return nil
	}

	startup := p.published == nil
	generation := p.props.GetMust(Interface, "Generation").(uint64)
	if !startup {
		generation++
	}

	var unset []string
	set := []string{fmt.Sprintf("%s=%d", GenerationVar, generation)}
	for k := range p.published {
		if _, ok := env[k]; !ok {
			unset = append(unset, k)
		}
	}
	for k, v := range env {
		if k == GenerationVar {
			log.Printf("[ERROR] %s is reserved; ignoring the vault's export of it", GenerationVar)
			continue
		}
		set = append(set, k+"="+v)
	}
	sort.Strings(unset)
	sort.Strings(set)

	if err := p.manager.UnsetAndSetEnvironment(unset, set); err != nil {
		return fmt.Errorf("could not set the session environment: %w", err)
	}
	p.published = maps.Clone(env)
	if startup {
		return nil
	}

	p.props.SetMust(Interface, "Generation", generation)
	return errors.Join(
		p.conn.Emit(ObjectPath, Interface+".SecretsRotated", generation),
		p.manager.TryRestartUnit(p.target),
	)
}
