/*
 *   Copyright 2025 Martin Proffitt <mproffitt@choclab.net>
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
	"slices"
	"testing"

	"github.com/notapipeline/bwv/v2/pkg/transport"
	"github.com/notapipeline/bwv/v2/pkg/types"
)

// TestOnSyncRunsEveryHook: publishing the environment and keeping the command
// links in step both hang off a sync, so a second hook must not replace the
// first.
func TestOnSyncRunsEveryHook(t *testing.T) {
	withClient(t, &transport.MockHttpClient{Responses: []transport.MockHttpResponse{
		{Code: 200, Body: []byte(`{"Profile":{"Key":"` + testUserKey + `"}}`)},
	}})

	b := newTestBwv(t)
	b.lr = &types.LoginResponse{}
	var ran []string
	b.OnSync(func() { ran = append(ran, "publish") })
	b.OnSync(func() { ran = append(ran, "links") })

	if err := b.Sync(); err != nil {
		t.Fatalf("Sync() error = %v", err)
	}
	if want := []string{"publish", "links"}; !slices.Equal(ran, want) {
		t.Errorf("hooks run = %q, want %q", ran, want)
	}
}

// TestPeriodicSyncRunsTheHooks covers the sync the reconcile loop makes every
// RECONCILE: the hooks, the command links among them, run after it too.
func TestPeriodicSyncRunsTheHooks(t *testing.T) {
	withClient(t, &transport.MockHttpClient{Responses: []transport.MockHttpResponse{
		{Code: 200, Body: []byte(`{"Profile":{"Key":"` + testUserKey + `"}}`)},
	}})

	b := newTestBwv(t)
	b.lr = &types.LoginResponse{}
	ran := 0
	b.OnSync(func() { ran++ })

	b.periodicSync(make(chan bool, 1))
	if ran != 1 {
		t.Errorf("hooks ran %d times after a periodic sync, want 1", ran)
	}
}

// A paused loop, while re-authentication syncs, neither syncs nor runs the
// hooks.
func TestPeriodicSyncWhilePausedDoesNothing(t *testing.T) {
	b := newTestBwv(t)
	b.lr = &types.LoginResponse{}
	ran := 0
	b.OnSync(func() { ran++ })
	b.reconcilePaused.Store(true)

	b.periodicSync(make(chan bool, 1))
	if ran != 0 {
		t.Errorf("hooks ran %d times while paused, want 0", ran)
	}
}
