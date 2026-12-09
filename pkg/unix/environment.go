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
package unix

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/notapipeline/bwv/v2/pkg/bitw"
)

// environment writes the environment file of a cipher with an environment
// field. A cipher that also has a command field gives its values only to the
// commands it names, so its file is removed instead.
func (a *Autoloader) environment(c *bitw.DecryptedCipher) error {
	environment, ok := c.Fields["environment"]
	if !ok {
		return nil
	}
	if _, scoped := c.Fields[bitw.CommandField]; scoped {
		name := environmentFile(c)
		if err := os.Remove(name); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("cipher %q : failed to remove environment file %q : error was %q", c.Name, name, err)
		}
		return nil
	}
	return a.createEnvironmentFile(strings.Split(environment, ","), c)
}

// environmentFile is the path of the cipher's environment file.
func environmentFile(c *bitw.DecryptedCipher) string {
	name := regexp.MustCompile(`[^a-zA-Z0-9 ]+`).ReplaceAllString(c.Name, "_")
	return filepath.Join(os.Getenv("HOME"), ".config", "bwv", "environment", name+".env")
}

// createEnvironmentFile creates an environment file for the given cipher
//
// Each cipher will be given its own environment file, named after the cipher
// created in the directory ~/.config/bwv/environment
//
// if the directory does not exists, it will be created with permissions 0700
// and the environment files created with permissions 0600.
func (a *Autoloader) createEnvironmentFile(environment []string, c *bitw.DecryptedCipher) (err error) {
	var (
		name      string
		envPrefix string
		file      *os.File
		envData   strings.Builder
	)
	envPrefix = strings.ToUpper(regexp.MustCompile(`[^a-zA-Z0-9 ]+`).ReplaceAllString(c.Name, "_"))
	name = environmentFile(c)
	if _, err := os.Stat(name); err != nil {
		if file, err = os.Create(name); err != nil {
			return fmt.Errorf("cipher %q : failed to create environment file %q : error was %q", c.Name, name, err)
		}
		if err = file.Close(); err != nil {
			return fmt.Errorf("cipher %q : failed to close environment file %q : error was %q", c.Name, name, err)
		}

		// These files contain sensitive information, so we should set the
		// permissions to User read/write only - no group or other access.
		if err = os.Chmod(name, 0600); err != nil {
			return fmt.Errorf("cipher %q : failed to set permissions on thea environment file %q : error was %q", c.Name, name, err)
		}
	}

	// Open the file for writing but keep the permissions the same - user read/write, group/other none.
	if file, err = os.OpenFile(name, os.O_WRONLY, 0600); err != nil {
		return fmt.Errorf("cipher %q : failed to open environment file %q : error was %q", c.Name, name, err)
	}

	for _, e := range environment {
		e = strings.TrimSpace(e)
		// Get answers nil, not "", for a name that is no property, so a
		// custom field is only reached once Get has no string for it.
		v, _ := c.Get(e).(string)
		if v == "" {
			v = c.Fields[e]
		}
		if v != "" {
			fmt.Fprintf(&envData, "export %s_%s=%s\n", envPrefix, strings.ToUpper(e), v)
		}
	}

	if _, err = file.WriteString(envData.String()); err != nil {
		_ = file.Close()
		return fmt.Errorf("cipher %q : failed to write environment file %q : error was %q", c.Name, name, err)
	}
	// Check the close error explicitly - a deferred close would drop a flush
	// failure and silently truncate this sensitive env file.
	if err = file.Close(); err != nil {
		return fmt.Errorf("cipher %q : failed to close environment file %q : error was %q", c.Name, name, err)
	}
	return
}
