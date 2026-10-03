//go:build !windows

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

package unix

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/coreos/go-systemd/v22/dbus"
)

const SYSTEMFILE string = `
[Unit]
Description=Bitwarden HTTP API
Wants=network-online.target
After=network-online.target

[Service]
Type=notify
# Startup waits, however long, for the credential store to unlock.
TimeoutStartSec=infinity
Environment="NO_DATELOG=true"
ExecStart=/usr/bin/bwv serve
# SIGHUP re-runs --autoload.
ExecReload=/bin/kill -HUP "$MAINPID"
Restart=always
RestartSec=2

[Install]
WantedBy=default.target
`

var systemd *dbus.Conn

func init() {
	var err error
	if systemd, err = dbus.NewUserConnectionContext(context.Background()); err != nil {
		log.Fatal("Failed to initialise dbus connection.", err)
	}
}

// InstallService install the bwv service to user systemd
//
// This will create a systemd service file in ~/.config/systemd/user
// and enable it to be started on login.
func InstallService(serviceName string) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("unable to locate the home directory: %v", err)
	}
	var (
		service     = fmt.Sprintf("%s.service", serviceName)
		servicePath = filepath.Join(home, ".config/systemd/user", service)
		file        *os.File
	)

	log.Printf("Creating service file %s\n", servicePath)
	if file, err = os.Create(servicePath); err != nil {
		return fmt.Errorf("unable to create service file: %v", err)
	}

	if _, err = file.WriteString(SYSTEMFILE); err != nil {
		return fmt.Errorf("unable to write service file: %v", err)
	}

	if err = file.Sync(); err != nil {
		return fmt.Errorf("unable to sync service file: %v", err)
	}
	if err = file.Close(); err != nil {
		return fmt.Errorf("unable to close service file: %v", err)
	}

	log.Printf("Enabling systemd user service '%s' and reloading daemon\n", serviceName)
	var files = []string{service}
	{
		_, _, err = systemd.EnableUnitFilesContext(context.Background(), files, false, true)
		if err != nil {
			return fmt.Errorf("failed to enable the %s service: %v", serviceName, err)
		}
	}

	if err = systemd.ReloadContext(context.Background()); err != nil {
		return fmt.Errorf("failed to reload the Daemon: %v", err)
	}

	return nil
}

// RemoveService kills the current bwv service and removes the service file
func RemoveService(serviceName string) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("unable to locate the home directory: %v", err)
	}
	var (
		channel     = make(chan string)
		service     = fmt.Sprintf("%s.service", serviceName)
		servicePath = filepath.Join(home, ".config/systemd/user", service)
	)
	_, err = systemd.StopUnitContext(context.Background(), service, "replace", channel)
	if err != nil {
		return fmt.Errorf("failed to stop %s service: %v", serviceName, err)
	}
	log.Println(<-channel)

	var files = []string{service}
	_, err = systemd.DisableUnitFilesContext(context.Background(), files, false)
	if err != nil {
		return fmt.Errorf("failed to disable the %s service: %v", serviceName, err)
	}

	if err = systemd.ReloadContext(context.Background()); err != nil {
		return fmt.Errorf("failed to reload the Daemon: %v", err)
	}
	if err = os.Remove(servicePath); err != nil {
		return fmt.Errorf("unable to delete service file at %s. %v", servicePath, err)
	}
	return nil
}
