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
package oidc

import (
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strings"
)

// ConnectorParam is the authorization request parameter that has Dex skip its
// connector chooser and sign in through the connector it names.
const ConnectorParam = "connector_id"

// connectorID is what a connector may be called: Dex connector ids in
// practice, and nothing a query string would need to escape.
var connectorID = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// ConnectorRule chooses the Dex connector for the sign-ins of the identity
// providers whose host its pattern matches.
type ConnectorRule struct {
	pattern   string
	connector string
}

// ParseConnectorRule parses entry, pattern=connector: pattern is a path.Match
// pattern for a host, without a port, matched case-insensitively; connector is
// a Dex connector id of letters, digits, '.', '_' and '-'.
func ParseConnectorRule(entry string) (ConnectorRule, error) {
	pattern, connector, ok := strings.Cut(entry, "=")
	if !ok {
		return ConnectorRule{}, errors.New("not pattern=connector")
	}
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	connector = strings.TrimSpace(connector)
	switch {
	case pattern == "":
		return ConnectorRule{}, errors.New("no host pattern")
	case connector == "":
		return ConnectorRule{}, errors.New("no connector")
	case !connectorID.MatchString(connector):
		return ConnectorRule{}, fmt.Errorf("connector %q is not a Dex connector id ([A-Za-z0-9._-]+)", connector)
	}
	if _, err := path.Match(pattern, ""); err != nil {
		return ConnectorRule{}, fmt.Errorf("host pattern %q: %w", pattern, err)
	}
	return ConnectorRule{pattern: pattern, connector: connector}, nil
}

// Pattern is the host pattern the rule applies to, in lower case.
func (r ConnectorRule) Pattern() string { return r.pattern }

// Connector is the Dex connector the rule chooses.
func (r ConnectorRule) Connector() string { return r.connector }

// matches reports whether host, without a port, is one the rule applies to.
func (r ConnectorRule) matches(host string) bool {
	// The pattern was checked when it was parsed: Match cannot fail.
	ok, _ := path.Match(r.pattern, strings.ToLower(host))
	return ok
}

// ConnectorRules are the vault's connector rules, in vault order.
type ConnectorRules []ConnectorRule

// For is the connector the first rule matching host chooses.
func (rs ConnectorRules) For(host string) (string, bool) {
	for _, r := range rs {
		if r.matches(host) {
			return r.connector, true
		}
	}
	return "", false
}

// Apply chooses the connector for the sign-in raw: when a rule matches its
// host and it names no connector itself, it returns raw with connector_id
// appended to its query, every other parameter kept as it was, and the
// connector. Otherwise it returns raw unchanged.
func (rs ConnectorRules) Apply(raw string) (string, string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Query().Has(ConnectorParam) {
		return raw, "", false
	}
	connector, ok := rs.For(u.Hostname())
	if !ok {
		return raw, "", false
	}
	param := ConnectorParam + "=" + url.QueryEscape(connector)
	if u.RawQuery == "" {
		u.RawQuery = param
	} else {
		u.RawQuery += "&" + param
	}
	return u.String(), connector, true
}
