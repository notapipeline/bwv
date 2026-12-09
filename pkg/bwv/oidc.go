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
package bwv

import "context"

// OIDC lists the commands the vault's oidc fields name: those whose browser
// sign-ins bwv completes silently.
func (c *Client) OIDC(ctx context.Context) ([]string, error) {
	var commands []string
	if err := c.call(ctx, "oidc", &commands, "OIDC"); err != nil {
		return nil, err
	}
	return commands, nil
}

// Login hands bwv the sign-in url a command opened; caller names the process
// chain that opened it, for the notification and the journal. It returns once
// bwv has taken the sign-in, not once it is done.
func (c *Client) Login(ctx context.Context, url, caller string) error {
	return c.call(ctx, caller, nil, "Login", url, caller)
}
