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

import "log"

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
