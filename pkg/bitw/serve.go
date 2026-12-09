/*
 *   Copyright 2022 Martin Proffitt <mproffitt@choclab.net>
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
	"fmt"
	"strconv"

	"github.com/coreos/go-systemd/v22/daemon"
	"github.com/notapipeline/bwv/v2/pkg/types"
)

// Daemon serves secrets from a local in-memory cache
type Daemon struct {
	Bwv *Bwv

	// Ready, when set, runs once Setup has unlocked and synced the vault; the
	// server only reports itself ready to systemd once it succeeds.
	Ready func() error
}

// NewDaemon creates a new Daemon object
func NewDaemon() *Daemon {
	return &Daemon{
		Bwv: NewBwv(),
	}
}

// unique returns a unique list of strings
func unique(what []string) (unique []string) {
	unique = make([]string, 0, len(what))
	m := map[string]bool{}

	for _, v := range what {
		if !m[v] {
			m[v] = true
			unique = append(unique, v)
		}
	}
	return
}

// parseFields returns a map of field values for the given cipher
func (s *Daemon) parseFields(c DecryptedCipher, fields []string) (values map[string]any) {
	var ok bool
	fields = unique(fields)
	values = make(map[string]any)

	for _, f := range fields {
		var v any
		if v, ok = c.Fields[f]; ok && v != "" {
			values[f] = v
		}
	}
	return
}

// parseProperties returns a map of property values for the given cipher
func (s *Daemon) parseProperties(c DecryptedCipher, properties []string) (values map[string]any) {
	properties = unique(properties)
	values = make(map[string]any)

	for _, p := range properties {
		var v any
		if v = c.Get(p); v != "" && v != nil {
			values[p] = v
		}
	}
	return
}

// parseAttachments returns a map of attachment values for the given cipher
func (s *Daemon) parseAttachments(c DecryptedCipher, attachments []string) (values map[string]any) {
	attachments = unique(attachments)
	values = make(map[string]any)

	for _, a := range attachments {
		var v any
		if v = c.Attachments[a]; v != "" {
			values[a] = v
		}
	}
	return
}

// shapeResponse builds the response payload for the ciphers matching a path.
//
//   - Nothing requested: the full cipher(s) are returned as an array.
//   - fields/properties/attachments requested, one cipher: the flat value map
//     (or {"value": x} when a single value was requested).
//   - the same, multiple ciphers: a map keyed by cipher id, each value shaped as
//     the single-cipher case, so nothing is silently dropped.
func (s *Daemon) shapeResponse(ciphers []DecryptedCipher, params map[string][]string) any {
	var requested bool
	for _, k := range []string{"fields", "properties", "attachments"} {
		if v, ok := params[k]; ok && len(v) > 0 {
			requested = true
			break
		}
	}

	if !requested {
		return ciphers
	}

	if len(ciphers) == 1 {
		values, n := s.collectRequested(ciphers[0], params)
		if n == 0 {
			// Asked for something absent on the only match: fall back to
			// returning the full cipher rather than an empty object.
			return ciphers
		}
		return collapse(values, n)
	}

	shaped := make(map[string]any, len(ciphers))
	for _, c := range ciphers {
		values, n := s.collectRequested(c, params)
		shaped[c.ID.String()] = collapse(values, n)
	}
	return shaped
}

// collectRequested gathers the requested fields, properties and attachments for
// a single cipher. n is the number of values collected (matching the previous
// responseLen semantics, so collisions between the three are counted once each).
func (s *Daemon) collectRequested(c DecryptedCipher, params map[string][]string) (values map[string]any, n int) {
	values = make(map[string]any)
	if fields, ok := params["fields"]; ok && len(fields) > 0 {
		for k, v := range s.parseFields(c, fields) {
			values[k] = v
			n++
		}
	}
	if properties, ok := params["properties"]; ok && len(properties) > 0 {
		for k, v := range s.parseProperties(c, properties) {
			values[k] = v
			n++
		}
	}
	if attachments, ok := params["attachments"]; ok && len(attachments) > 0 {
		for k, v := range s.parseAttachments(c, attachments) {
			values[k] = v
			n++
		}
	}
	return values, n
}

// collapse renders a single value as {"value": x} and anything else as the map
// itself, preserving the original single-cipher response shape.
func collapse(values map[string]any, n int) any {
	if n == 1 {
		for _, v := range values {
			return map[string]any{"value": v}
		}
	}
	return values
}

// boolParam reports whether a query parameter is set and truthy. A bare
// parameter with no value (?securenotes) counts as true.
func boolParam(params map[string][]string, key string) bool {
	v, ok := params[key]
	if !ok {
		return false
	}

	if len(v) == 0 || v[0] == "" {
		return true
	}

	b, err := strconv.ParseBool(v[0])
	return err == nil && b
}

// filterSecureNotes reduces ciphers to Bitwarden secure notes when the
// securenotes parameter is set. Bitwarden keeps a secure note's content in the
// same notes field every other cipher type carries, so this is a filter on the
// item type, not a different field.
func filterSecureNotes(ciphers []DecryptedCipher, params map[string][]string) []DecryptedCipher {
	if !boolParam(params, "securenotes") {
		return ciphers
	}

	var filtered = make([]DecryptedCipher, 0, len(ciphers))
	for _, c := range ciphers {
		if c.Type == int(types.CipherNote) {
			filtered = append(filtered, c)
		}
	}
	return filtered
}

// Lookup returns the items matching path, shaped by q.
func (s *Daemon) Lookup(path string, q types.Query) (types.SecretResponse, error) {
	var params = map[string][]string{
		"fields":      q.Fields,
		"properties":  q.Properties,
		"attachments": q.Attachments,
	}
	if q.SecureNotes {
		params["securenotes"] = []string{"true"}
	}

	ciphers, ok := s.Bwv.Get(path)
	if !ok {
		return types.SecretResponse{}, fmt.Errorf("path '%s' %w", path, types.ErrNotFound)
	}
	if ciphers = filterSecureNotes(ciphers, params); len(ciphers) == 0 {
		return types.SecretResponse{}, fmt.Errorf("secure notes at path '%s' %w", path, types.ErrNotFound)
	}
	return types.SecretResponse{Message: s.shapeResponse(ciphers, params)}, nil
}

// Env returns the environment the vault's command fields give command.
func (s *Daemon) Env(command string) (map[string]string, error) {
	return s.Bwv.Env(command)
}

// Access lists what the vault's command fields grant, without values.
func (s *Daemon) Access(command string) ([]types.Grant, error) {
	return s.Bwv.Access(command)
}

// Serve unlocks the vault and reports ready. The vault stays in memory,
// reconciled in the background, after it returns.
func (s *Daemon) Serve(autoload *chan bool) error {
	if autoload != nil {
		s.Bwv.autoload = autoload
	}
	if _, err := s.Bwv.Setup(); err != nil {
		return err
	}
	return s.ready()
}

// ready runs the Ready hook, then tells systemd (Type=notify) the server is up.
// Outside systemd, NOTIFY_SOCKET is unset and nothing is sent.
func (s *Daemon) ready() error {
	if s.Ready != nil {
		if err := s.Ready(); err != nil {
			return fmt.Errorf("server not ready: %w", err)
		}
	}
	if _, err := daemon.SdNotify(false, daemon.SdNotifyReady); err != nil {
		return fmt.Errorf("could not notify systemd of readiness: %w", err)
	}
	return nil
}
