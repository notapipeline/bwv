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
package tools

import (
	"testing"

	"r00t2.io/gokwallet"
)

// At boot bwv polls before kwalletd is up: the first discovery sees no wallets.
// A later poll, once kwalletd is running, must discover again rather than
// reuse the empty result for the life of the process.
func TestKWalletRediscoversAfterEmptyDiscovery(t *testing.T) {
	t.Setenv("USE_LIBSECRET", "")
	wm = nil
	t.Cleanup(func() { wm = nil })

	var calls int
	orig := newWalletManager
	newWalletManager = func(*gokwallet.RecurseOpts, ...string) (*gokwallet.WalletManager, error) {
		calls++
		return &gokwallet.WalletManager{Wallets: map[string]*gokwallet.Wallet{}}, nil
	}
	t.Cleanup(func() { newWalletManager = orig })

	for i := 0; i < 2; i++ {
		if v, err := getSecretFromKWallet("BW_EMAIL"); err != nil || v != "" {
			t.Fatalf("getSecretFromKWallet() = %q, %v; want empty, nil", v, err)
		}
	}
	if calls != 2 {
		t.Fatalf("wallet manager built %d times across 2 empty polls; want 2", calls)
	}
}

// kwallet answering without the secret must not hide the Secret Service.
func TestGetSecretFallsThroughToSecretServiceWhenKWalletIsEmpty(t *testing.T) {
	origK, origS := kwalletSecret, secretServiceSecret
	t.Cleanup(func() { kwalletSecret, secretServiceSecret = origK, origS })
	kwalletSecret = func(string) (string, error) { return "", nil }
	secretServiceSecret = func(string) (string, error) { return "from-secret-service", nil }

	if got := getSecret("BW_TEST_ONLY_KEY"); got != "from-secret-service" {
		t.Fatalf("getSecret() = %q; want %q", got, "from-secret-service")
	}
}
