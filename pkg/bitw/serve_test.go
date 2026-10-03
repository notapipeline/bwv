/*
 *   Copyright 2023 Martin Proffitt <mproffitt@choclab.net>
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
	"testing"

	"github.com/notapipeline/bwv/v2/pkg/cache"
)

func setupSuite(t *testing.T) func(t *testing.T) {
	t.Log("Setting up serve test suite")
	osc := cache.Instance
	ocm := cache.MasterPassword
	ogs := getSecrets

	return func(t *testing.T) {
		cache.Instance = osc
		cache.MasterPassword = ocm
		getSecrets = ogs
		cache.Reset()
	}
}
