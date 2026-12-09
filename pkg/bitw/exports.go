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
	"errors"
	"fmt"
	"log"
	"regexp"
	"strings"
)

// ExportField names the cipher field mapping vault values to session
// environment variables, as a comma separated list of VARIABLE:source pairs,
// e.g. "GITHUB_TOKEN:full-access-token,OPSCTL_GITHUB_TOKEN:full-access-token".
// A source is a cipher property (password, username, ...) or a custom field.
const ExportField = "export"

var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Exports returns the environment mapped by every cipher's export field. Bad
// mappings are skipped and reported together in the error, alongside whatever
// did resolve; errors name variables and fields, never values.
//
// Attachments are never decrypted, so this is cheap enough to run on every
// sync.
func (b *Bwv) Exports() (map[string]string, error) {
	var (
		env   = make(map[string]string)
		owner = make(map[string]string)
		errs  []error
	)

	for _, cipher := range b.decryptedBodies() {
		spec, ok := cipher.Fields[ExportField]
		if !ok {
			continue
		}
		// An item with a command field gives its exports only to the commands
		// it names.
		if _, scoped := cipher.Fields[CommandField]; scoped {
			continue
		}
		name := cipher.Name

		for _, entry := range strings.Split(spec, ",") {
			variable, value, err := resolveExport(cipher, strings.TrimSpace(entry))
			switch {
			case err != nil:
				errs = append(errs, fmt.Errorf("cipher %q: %w", name, err))
			case owner[variable] != "" && env[variable] != value:
				errs = append(errs, fmt.Errorf("cipher %q: %s already exported with a different value by cipher %q", name, variable, owner[variable]))
			default:
				env[variable], owner[variable] = value, name
			}
		}
	}
	return env, errors.Join(errs...)
}

// resolveExport resolves one VARIABLE:source pair against the cipher.
func resolveExport(c *DecryptedCipher, entry string) (variable, value string, err error) {
	variable, source, ok := strings.Cut(entry, ":")
	if !ok {
		return "", "", fmt.Errorf("export entry %q is not VARIABLE:source", entry)
	}
	if !envName.MatchString(variable) {
		return "", "", fmt.Errorf("export entry %q: %q is not a valid variable name", entry, variable)
	}
	if v, ok := c.value(source); ok {
		return variable, v, nil
	}
	return "", "", fmt.Errorf("export %s: cipher has no value for %q", variable, source)
}

// value is the cipher's non-empty property or custom field named source.
func (c *DecryptedCipher) value(source string) (string, bool) {
	if v, ok := c.Get(source).(string); ok && v != "" {
		return v, true
	}
	if v := c.Fields[source]; v != "" {
		return v, true
	}
	return "", false
}

// decryptedBodies decrypts every cipher in the vault without its attachments.
// A cipher whose name cannot be decrypted is logged and left out.
func (b *Bwv) decryptedBodies() []*DecryptedCipher {
	var ciphers []*DecryptedCipher
	for _, item := range b.Secrets.Data.Sync.Secrets {
		name, err := b.Secrets.DecryptCipherStr(item.Name, item.Key)
		if err != nil {
			log.Printf("[ERROR] cannot decrypt name for cipher id=%s: %v", item.ID, err)
			continue
		}
		cipher := NewDecryptedCipher(b)
		cipher.decryptBody(item, name)
		ciphers = append(ciphers, cipher)
	}
	return ciphers
}
