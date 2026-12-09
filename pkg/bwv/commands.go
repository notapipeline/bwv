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

// Package bwv is a client for a running bwv server, for applications that want
// to read secrets from the local vault daemon. bwv serves the vault to the
// user's own processes on the session bus.
//
//	c, err := bwv.NewClient(bwv.Options{})
//	if err != nil {
//	        return err
//	}
//	defer c.Close()
//
//	values, err := c.GetProperties(ctx, "choclab/customers/acmecorp", "company")
package bwv

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/notapipeline/bwv/v2/pkg/types"
)

// Env returns the environment the vault's command fields give command - glab,
// or glab@work - for running it. It fails, rather than returning part of it,
// when any of its variables cannot be served; ErrNotFound means no item names
// command.
func (c *Client) Env(ctx context.Context, command string) (map[string]string, error) {
	var env map[string]string
	if err := c.call(ctx, command, &env, "Env", command); err != nil {
		return nil, err
	}
	return env, nil
}

// Access lists what the vault's command fields grant, for command or, when it
// is empty, for every command. Grants never carry values; a grant that cannot
// be served says why in its Problem.
func (c *Client) Access(ctx context.Context, command string) ([]types.Grant, error) {
	var body string
	if err := c.call(ctx, command, &body, "Access", command); err != nil {
		return nil, err
	}
	var grants []types.Grant
	if err := json.Unmarshal([]byte(body), &grants); err != nil {
		return nil, fmt.Errorf("bwv: unexpected response for access to %q: %w", command, err)
	}
	return grants, nil
}
