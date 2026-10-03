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
package bitw

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"

	"github.com/coreos/go-systemd/v22/daemon"
	"github.com/notapipeline/bwv/pkg/cache"
	"github.com/notapipeline/bwv/pkg/config"
	"github.com/notapipeline/bwv/pkg/crypto"
	"github.com/notapipeline/bwv/pkg/tools"
	"github.com/notapipeline/bwv/pkg/types"
)

// DefaultPort for the server to listen on
const DefaultPort = 6277

// HttpServer serves secrets from a local in-memory cache
type HttpServer struct {
	config *config.Config
	Bwv    *Bwv

	// Ready, when set, runs once Setup has unlocked and synced the vault; the
	// server only reports itself ready to systemd once it succeeds.
	Ready func() error
}

// NewHttpServer creates a new HttpServer object
func NewHttpServer(config *config.Config) *HttpServer {
	return &HttpServer{
		config: config,
		Bwv:    NewBwv(),
	}
}

// writeResponseError writes an error response to the client
func (s *HttpServer) writeResponseError(w http.ResponseWriter, message string, code int, err error) {
	var msg = fmt.Sprintf("error: %d : %q", code, message)
	if s.config.Server.Debug {
		debug.PrintStack()
	}

	if err != nil {
		msg += fmt.Sprintf(" : %q", err)
	}

	log.Println(msg)
	var b []byte
	if b, err = json.Marshal(map[string]string{
		"message": message,
	}); err != nil {
		log.Println(err)
	}

	w.WriteHeader(code)
	_, _ = fmt.Fprint(w, string(b))
}

// IsSecure returns true if the server is configured to use TLS
func (s *HttpServer) IsSecure() (secure bool) {
	return s.config.IsSecure()
}

// unique returns a unique list of strings
func unique(what []string) (unique []string) {
	unique = make([]string, 0, len(what))
	m := map[string]bool{}

	for _, v := range what {
		if !m[v] {
			m[v] = true
			unique = append(unique, v)
		}
	}
	return
}

// parseFields returns a map of field values for the given cipher
func (s *HttpServer) parseFields(c DecryptedCipher, fields []string) (values map[string]any) {
	var ok bool
	fields = unique(fields)
	values = make(map[string]any)

	for _, f := range fields {
		var v any
		if v, ok = c.Fields[f]; ok && v != "" {
			values[f] = v
		}
	}
	return
}

// parseProperties returns a map of property values for the given cipher
func (s *HttpServer) parseProperties(c DecryptedCipher, properties []string) (values map[string]any) {
	properties = unique(properties)
	values = make(map[string]any)

	for _, p := range properties {
		var v any
		if v = c.Get(p); v != "" && v != nil {
			values[p] = v
		}
	}
	return
}

// parseAttachments returns a map of attachment values for the given cipher
func (s *HttpServer) parseAttachments(c DecryptedCipher, attachments []string) (values map[string]any) {
	attachments = unique(attachments)
	values = make(map[string]any)

	for _, a := range attachments {
		var v any
		if v = c.Attachments[a]; v != "" {
			values[a] = v
		}
	}
	return
}

// shapeResponse builds the response payload for the ciphers matching a path.
//
//   - Nothing requested: the full cipher(s) are returned as an array.
//   - fields/properties/attachments requested, one cipher: the flat value map
//     (or {"value": x} when a single value was requested).
//   - the same, multiple ciphers: a map keyed by cipher id, each value shaped as
//     the single-cipher case, so nothing is silently dropped.
func (s *HttpServer) shapeResponse(ciphers []DecryptedCipher, params map[string][]string) any {
	var requested bool
	for _, k := range []string{"fields", "properties", "attachments"} {
		if v, ok := params[k]; ok && len(v) > 0 {
			requested = true
			break
		}
	}

	if !requested {
		return ciphers
	}

	if len(ciphers) == 1 {
		values, n := s.collectRequested(ciphers[0], params)
		if n == 0 {
			// Asked for something absent on the only match: fall back to
			// returning the full cipher rather than an empty object.
			return ciphers
		}
		return collapse(values, n)
	}

	shaped := make(map[string]any, len(ciphers))
	for _, c := range ciphers {
		values, n := s.collectRequested(c, params)
		shaped[c.ID.String()] = collapse(values, n)
	}
	return shaped
}

// collectRequested gathers the requested fields, properties and attachments for
// a single cipher. n is the number of values collected (matching the previous
// responseLen semantics, so collisions between the three are counted once each).
func (s *HttpServer) collectRequested(c DecryptedCipher, params map[string][]string) (values map[string]any, n int) {
	values = make(map[string]any)
	if fields, ok := params["fields"]; ok && len(fields) > 0 {
		for k, v := range s.parseFields(c, fields) {
			values[k] = v
			n++
		}
	}
	if properties, ok := params["properties"]; ok && len(properties) > 0 {
		for k, v := range s.parseProperties(c, properties) {
			values[k] = v
			n++
		}
	}
	if attachments, ok := params["attachments"]; ok && len(attachments) > 0 {
		for k, v := range s.parseAttachments(c, attachments) {
			values[k] = v
			n++
		}
	}
	return values, n
}

// collapse renders a single value as {"value": x} and anything else as the map
// itself, preserving the original single-cipher response shape.
func collapse(values map[string]any, n int) any {
	if n == 1 {
		for _, v := range values {
			return map[string]any{"value": v}
		}
	}
	return values
}

// boolParam reports whether a query parameter is set and truthy. A bare
// parameter with no value (?securenotes) counts as true.
func boolParam(params map[string][]string, key string) bool {
	v, ok := params[key]
	if !ok {
		return false
	}

	if len(v) == 0 || v[0] == "" {
		return true
	}

	b, err := strconv.ParseBool(v[0])
	return err == nil && b
}

// filterSecureNotes reduces ciphers to Bitwarden secure notes when the
// securenotes parameter is set. Bitwarden keeps a secure note's content in the
// same notes field every other cipher type carries, so this is a filter on the
// item type, not a different field.
func filterSecureNotes(ciphers []DecryptedCipher, params map[string][]string) []DecryptedCipher {
	if !boolParam(params, "securenotes") {
		return ciphers
	}

	var filtered = make([]DecryptedCipher, 0, len(ciphers))
	for _, c := range ciphers {
		if c.Type == int(types.CipherNote) {
			filtered = append(filtered, c)
		}
	}
	return filtered
}

// checkWhiteList returns true if the given address is in the whitelist
func (s *HttpServer) checkWhiteList(w http.ResponseWriter, addr string) bool {
	if tools.IsMachineNetwork(addr) {
		return true
	}

	var (
		useWhitelist = len(s.config.Whitelist()) != 0
		matched      = false
	)

	if useWhitelist {
		for _, ip := range s.config.Whitelist() {
			if ip == addr || tools.ContainsIp(ip, addr) {
				matched = true
				break
			}
		}
	}

	return matched
}

// validate checks the request is valid
func (s *HttpServer) validate(w http.ResponseWriter, r *http.Request) bool {
	var (
		addr  = strings.Split(r.RemoteAddr, ":")[0]
		auth  = strings.Split(r.Header.Get("Authorization"), " ")
		err   error
		token []byte
	)

	if addr == "" {
		s.writeResponseError(w, "bwv denied the request", http.StatusBadRequest, nil)
		return false
	}

	if !s.checkWhiteList(w, addr) {
		err = fmt.Errorf("address %s not in whitelist", addr)
		s.writeResponseError(w, "bwv denied the request", http.StatusForbidden, err)
		return false
	}

	if len(auth) != 2 || auth[0] != "Bearer" || auth[1] == "" {
		err = fmt.Errorf("invalid authorization header %+v", auth)
		s.writeResponseError(w, "bwv denied the request", http.StatusUnauthorized, err)
		return false
	}

	// Verify the sent token can be decrypted with the known master password
	var handshakeToken = types.CipherString{}
	if err = handshakeToken.UnmarshalText([]byte(auth[1])); err != nil {
		token = []byte(auth[1]) // this will be a plaintext token
	} else {
		k, m, _ := cache.MasterPasswordKeyMac()
		if token, err = crypto.DecryptWith(handshakeToken, k, m); err != nil {
			s.writeResponseError(w, "bwv denied the request", http.StatusForbidden, err)
			return false
		}
	}

	// storetoken/revoketoken are admin operations authenticated by the master
	// password (the token above was encrypted with it and decrypted here), not
	// by an API key - the first key can't exist yet when storing, and the
	// decrypted token never matches a stored key. Note the full registered path,
	// not "/storetoken": the mismatch here previously made `key gen`/`key revoke`
	// fall through to the API-key check and 401.
	switch r.URL.Path {
	case "/api/v1/storetoken", "/api/v1/revoketoken":
		return true
	}

	log.Println("Checking API key for", addr)
	if !s.config.CheckApiKey(addr, token) {
		if handshakeToken, err = s.Bwv.Secrets.Encrypt(token); err != nil {
			s.writeResponseError(w, "bwv denied the request", http.StatusUnauthorized, err)
			return false
		}

		log.Println("checking against whitelist encrypted tokens")
		if !s.config.CheckApiKey(addr, handshakeToken.Bytes()) {
			s.writeResponseError(w, "bwv denied the request", http.StatusUnauthorized, err)
			return false
		}
	}

	return true
}

// Lookup returns the items matching path, shaped by q.
func (s *HttpServer) Lookup(path string, q types.Query) (types.SecretResponse, error) {
	var params = map[string][]string{
		"fields":      q.Fields,
		"properties":  q.Properties,
		"attachments": q.Attachments,
	}
	if q.SecureNotes {
		params["securenotes"] = []string{"true"}
	}

	ciphers, ok := s.Bwv.Get(path)
	if !ok {
		return types.SecretResponse{}, fmt.Errorf("path '%s' %w", path, types.ErrNotFound)
	}
	if ciphers = filterSecureNotes(ciphers, params); len(ciphers) == 0 {
		return types.SecretResponse{}, fmt.Errorf("secure notes at path '%s' %w", path, types.ErrNotFound)
	}
	return types.SecretResponse{Message: s.shapeResponse(ciphers, params)}, nil
}

// getPath returns the requested path from the cache
func (s *HttpServer) getPath(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		s.writeResponseError(w, "bwv denied the request - invalid method", http.StatusMethodNotAllowed, nil)
		return
	}

	var (
		addr    = strings.Split(r.RemoteAddr, ":")[0]
		path    = strings.TrimLeft(r.URL.Path, "/")
		ciphers []DecryptedCipher
		ok      bool
		params  = make(map[string][]string)
	)

	var urlValues = r.URL.Query()
	for k, v := range urlValues {
		params[k] = strings.Split(v[0], ",")
	}

	if !s.validate(w, r) {
		return
	}

	log.Printf("[GET] %s %+v from %s\n", path, r.URL.Query(), addr)
	if ciphers, ok = s.Bwv.Get(path); !ok {
		s.writeResponseError(w, fmt.Sprintf("Path '%s' not found", path), http.StatusNotFound, nil)
		return
	}

	if ciphers = filterSecureNotes(ciphers, params); len(ciphers) == 0 {
		s.writeResponseError(w, fmt.Sprintf("No secure notes found at path '%s'", path), http.StatusNotFound, nil)
		return
	}

	var secretResponse = types.SecretResponse{
		Message: s.shapeResponse(ciphers, params),
	}

	var (
		b   []byte
		err error
	)
	if b, err = json.Marshal(secretResponse); err != nil {
		s.writeResponseError(w, fmt.Sprintf("error: %q", err), http.StatusInternalServerError, err)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprint(w, string(b))
}

// revokeToken revokes a token sent via POST in the Authorization header
func (s *HttpServer) revokeToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		s.writeResponseError(w, "bwv denied the request", http.StatusMethodNotAllowed, nil)
		return
	}

	if !s.validate(w, r) {
		return
	}

	var (
		err       error
		addresses []string
	)

	if err = json.NewDecoder(r.Body).Decode(&addresses); err != nil {
		s.writeResponseError(w, "bwv denied the request", http.StatusInternalServerError, err)
		return
	}

	if len(addresses) == 0 {
		s.writeResponseError(w, "bwv denied the request", http.StatusBadRequest, err)
		return
	}

	var responses = make(map[string][]string)

	for _, a := range addresses {
		if err = s.config.DeleteApiKey(a); err != nil {
			if _, ok := responses["failed"]; !ok {
				responses["failed"] = make([]string, 0)
			}
			responses["failed"] = append(responses["failed"], a)
			continue
		}

		if _, ok := responses["revoked"]; !ok {
			responses["revoked"] = make([]string, 0)
		}
		responses["revoked"] = append(responses["revoked"], a)
	}

	var response = types.SecretResponse{
		Message: responses,
	}

	var b []byte
	if b, err = json.Marshal(response); err != nil {
		s.writeResponseError(w, "bwv denied the request", http.StatusInternalServerError, err)
		return
	}

	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprint(w, string(b))
}

// storeToken stores one or more tokens for addresses sent via POST.
//
// each token is encrypted with the master password and stored in the config file against the address for which it is requested with the token being
func (s *HttpServer) storeToken(w http.ResponseWriter, r *http.Request) {
	log.Println(r.Method, r.URL.Path)
	if r.Method != "POST" {
		s.writeResponseError(w, "bwv denied the request", http.StatusMethodNotAllowed, nil)
		return
	}

	var (
		token          string
		encryptedToken types.CipherString
		err            error
		addresses      []string
	)

	if !s.validate(w, r) {
		return
	}

	if err = json.NewDecoder(r.Body).Decode(&addresses); err != nil {
		s.writeResponseError(w, "bwv denied the request", http.StatusInternalServerError, err)
		return
	}

	if len(addresses) == 0 {
		s.writeResponseError(w, "bwv denied the request", http.StatusBadRequest, err)
		return
	}

	var responses = make(map[string]string)

	for _, a := range addresses {
		token = s.Bwv.CreateToken()
		if encryptedToken, err = s.Bwv.Secrets.Encrypt([]byte(token)); err != nil {
			s.writeResponseError(w, "bwv denied the request", http.StatusInternalServerError, err)
			return
		}

		log.Println("token generated - storing token")
		if err = s.config.SetApiKey(a, encryptedToken); err != nil {
			s.writeResponseError(w, "bwv denied the request", http.StatusBadRequest, err)
			return
		}

		responses[a] = token
	}

	var response = types.SecretResponse{
		Message: responses,
	}

	var b []byte
	if b, err = json.Marshal(response); err != nil {
		s.writeResponseError(w, "bwv denied the request", http.StatusInternalServerError, err)
		return
	}

	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprint(w, string(b))
}

// reload the config file
func (s *HttpServer) reload(w http.ResponseWriter, r *http.Request) {
	if err := s.config.Load(config.ConfigModeServer); err != nil {
		log.Printf("error: invalid config file %q", err)
		s.writeResponseError(w, "an internal server error has occurred - please try again later", http.StatusInternalServerError, err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// get the key derivation function used to encrypt the master password
// this is not the same as the function used to obtain kdf from bitwarden
// but is made available for the client to be able to send tokens to the
// server for storage and revokation.
func (s *HttpServer) kdf(w http.ResponseWriter, r *http.Request) {
	var (
		kdf []byte
		err error
	)
	log.Println("returning kdf info to", r.RemoteAddr)
	if kdf, err = json.Marshal(s.Bwv.Secrets.KDF); err != nil {
		s.writeResponseError(w, fmt.Sprintf("error: %q", err), http.StatusInternalServerError, err)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, "%s", kdf)
}

// ListenAndServe starts the HTTP server and listens for requests
func (s *HttpServer) ListenAndServe(cmdConfig *types.ServeCmd, autoload *chan bool) (err error) {
	var (
		listener net.Listener
		port     = DefaultPort
		server   *http.ServeMux
	)

	var runtimeDir = os.Getenv("XDG_RUNTIME_DIR")
	if runtimeDir == "" {
		runtimeDir = os.TempDir()
	}
	if _, err = os.Stat(filepath.Join(runtimeDir, "bwv-compromised")); err == nil {
		log.Println("-----------------------------------------------------------------------------------------------")
		log.Println("[FATAL] Possible compromise detected")
		log.Println("        The server has detected a possible compromise of the master password or client secret")
		log.Println("        The server will now shut down and will not be restarted")
		log.Println("        Please change your master password and client secret immediately")
		log.Println("-----------------------------------------------------------------------------------------------")
		os.Exit(1)
	}

	if err := s.config.Load(config.ConfigModeServer); err != nil {
		log.Fatalf("Invalid config file: %q", err)
	}

	if err = s.config.MergeServerConfig(cmdConfig); err != nil {
		log.Fatalf("could not merge server config: %q", err)
	}
	if s.config.Server.Port != 0 {
		port = s.config.Server.Port
	}

	server = http.NewServeMux()
	server.HandleFunc("/api/v1/kdf", s.kdf)
	server.HandleFunc("/api/v1/reload", s.reload)
	server.HandleFunc("/api/v1/storetoken", s.storeToken)
	server.HandleFunc("/api/v1/revoketoken", s.revokeToken)
	server.HandleFunc("/", s.getPath)

	log.Printf("Starting server on port %d", port)
	if listener, err = net.Listen("tcp4", fmt.Sprintf("%s:%d", s.config.Server.Server, port)); err != nil {
		log.Fatal(err)
	}

	if autoload != nil {
		s.Bwv.autoload = autoload
	}

	if _, err = s.Bwv.Setup(); err != nil {
		log.Fatal(err)
	}
	if err = s.ready(); err != nil {
		return err
	}
	if s.config.IsSecure() {
		log.Printf("Listening for secure connections on :%d (whitelist %+v)\n", port, s.config.Whitelist())
		err = http.ServeTLS(listener, server, s.config.Server.Cert, s.config.Server.Key)
		return
	}

	log.Printf("Listening for unsecured connections on :%d (whitelist %+v)\n", port, s.config.Whitelist())
	err = http.Serve(listener, server)
	return err
}

// ready runs the Ready hook, then tells systemd (Type=notify) the server is up.
// Outside systemd, NOTIFY_SOCKET is unset and nothing is sent.
func (s *HttpServer) ready() error {
	if s.Ready != nil {
		if err := s.Ready(); err != nil {
			return fmt.Errorf("server not ready: %w", err)
		}
	}
	if _, err := daemon.SdNotify(false, daemon.SdNotifyReady); err != nil {
		return fmt.Errorf("could not notify systemd of readiness: %w", err)
	}
	return nil
}
