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
	"context"
	"errors"
	"fmt"
	"log"
	"math/rand"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/awnumar/memguard"
	"github.com/coreos/go-systemd/v22/daemon"
	"github.com/google/uuid"
	"github.com/notapipeline/bwv/pkg/cache"
	"github.com/notapipeline/bwv/pkg/config"
	"github.com/notapipeline/bwv/pkg/crypto"
	"github.com/notapipeline/bwv/pkg/transport"
	"github.com/notapipeline/bwv/pkg/types"
)

// Location identifies the servers to use for API calls
type Location string

// Server is a container for the API and Identity servers
type Server struct {
	ApiServer string
	IdtServer string
}

const (
	RECONCILE time.Duration = 5 * time.Minute
	CHUNKSIZE int           = 5
	EU        Location      = "eu"
	GLOBAL    Location      = "com"
)

// Bwv coordinates the interaction between the Bitwarden API and the local
// cache.
type Bwv struct {
	Secrets  *cache.SecretCache
	Endpoint *Server

	servers  map[Location]*Server
	lr       *types.LoginResponse
	autoload *chan bool

	// reconcilePaused blocks the reconcile loop while a re-authentication is in
	// progress. It replaces an earlier toggle-over-a-channel scheme that
	// desynced whenever an extra auth signal fired.
	reconcilePaused atomic.Bool

	// onSync runs after every successful sync.
	onSync atomic.Pointer[func()]
}

// NewBwv creates a new Bwv object
func NewBwv() *Bwv {
	b := Bwv{}
	b.servers = map[Location]*Server{
		EU: {
			ApiServer: "https://api.bitwarden.eu",
			IdtServer: "https://identity.bitwarden.eu",
		},
		GLOBAL: {
			ApiServer: "https://api.bitwarden.com",
			IdtServer: "https://identity.bitwarden.com",
		},
	}

	b.SetRegion(GLOBAL)
	return &b
}

// SetAutoload sets the channel that will be used to signal that the autoloader
// should be triggered.
func (b *Bwv) SetAutoload(c *chan bool) {
	b.autoload = c
}

// OnSync sets a function to run after every successful sync, from whichever
// goroutine ran it.
func (b *Bwv) OnSync(f func()) {
	b.onSync.Store(&f)
}

// SetRegion allows the regional endpoints to be set for API calls
func (b *Bwv) SetRegion(region Location) {
	b.Endpoint = b.servers[region]
}

// matchCipher returns the decrypted cipher when item matches the folder/entry
// selector, or nil when it doesn't (or its name cannot be decrypted). folder is
// "*" for any folder, "." for the vault root, or a resolved folder id in fid;
// entry is "*" for any name or an exact cipher name / id.
func (b *Bwv) matchCipher(item types.Secret, folder, entry string, fid uuid.UUID) *DecryptedCipher {
	matchesFolder := folder == "*" ||
		(folder == "." && item.FolderID == nil) ||
		(item.FolderID != nil && *item.FolderID == fid)

	if !matchesFolder {
		if item.ID.String() == entry {
			return NewDecryptedCipher(b).Decrypt(item, entry)
		}
		return nil
	}

	name, err := b.Secrets.DecryptCipherStr(item.Name, item.Key)
	if err != nil {
		log.Printf("[ERROR] cannot decrypt name for cipher id=%s: %v", item.ID, err)
		return nil
	}
	if name == entry || entry == "*" {
		return NewDecryptedCipher(b).Decrypt(item, name)
	}
	return nil
}

// Get returns a slice of DecryptedCipher objects that match the path
func (b *Bwv) Get(path string) ([]DecryptedCipher, bool) {
	var (
		entry         = filepath.Base(path)
		folder        = filepath.Dir(path)
		fid           uuid.UUID
		ciphers       = chunk(b.Secrets.Data.Sync.Secrets, CHUNKSIZE)
		decryptedchan = make(chan *DecryptedCipher)
		decrypted     = make([]DecryptedCipher, 0)
	)

	switch folder {
	case ".", "*":
	default:
		fid = b.getFolder(folder)
	}

	var wg sync.WaitGroup
	for _, chunk := range ciphers {
		wg.Add(1)
		go func(mychunk []types.Secret) {
			defer wg.Done()
			for _, item := range mychunk {
				if dc := b.matchCipher(item, folder, entry, fid); dc != nil {
					decryptedchan <- dc
				}
			}
		}(chunk)
	}

	go func() {
		wg.Wait()
		log.Println("Closing decryption channel")
		close(decryptedchan)
	}()

	for dc := range decryptedchan {
		decrypted = append(decrypted, *dc)
	}
	log.Println("Found", len(decrypted), "items")
	return decrypted, len(decrypted) > 0
}

// CreateToken generates a random string that can be used as a bearer token
// for operations passed from clients connecting remotely. These tokens are not
// used for clients running on the same host as the server as these are expected
// to use either the Bitwarden API key or the user's master password.
//
// When running onm the same host as the server, the should be expected to
// retrieve variables from either libsecret or kwallet, or from the environment.
func (b *Bwv) CreateToken() string {
	var letterRunes = []rune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890")
	r := make([]rune, 32)
	for i := range r {
		r[i] = letterRunes[rand.Intn(len(letterRunes))]
	}
	return string(r)
}

// Decrypt the token sent as Bearer in the Authorization header
func (b *Bwv) DecryptToken(token string) (string, error) {
	var t = types.CipherString{}
	if err := t.UnmarshalText([]byte(token)); err != nil {
		return "", fmt.Errorf("could not unmarshal token: %v", err)
	}

	return b.Secrets.DecryptStr(t)
}

// Sync the local cache with the server
func (b *Bwv) Sync() (err error) {
	data := &types.DataFile{
		LoginResponse: b.lr,
		DeviceID:      "bwv",
		KDF:           b.lr.KDFInfo,
	}
	ctx := context.Background()
	ctx = context.WithValue(ctx, transport.AuthToken{}, b.lr.AccessToken)

	if err = transport.DefaultHttpClient.Get(ctx, b.Endpoint.ApiServer+"/sync", &data.Sync); err != nil {
		if errors.Is(err, transport.ErrUnauthorized{}) {
			return
		}
		err = fmt.Errorf("could not sync: %w", err)
		return
	}

	data.LastSync = time.Now()
	if err = b.Secrets.Update(data); err != nil {
		err = fmt.Errorf("could not update secrets: %w", err)
		return
	}

	log.Println("Sync complete")
	if f := b.onSync.Load(); f != nil {
		(*f)()
	}
	return
}

// salt is used to salt the master password when encrypting the hashed password
// for storage in the secret cache.
func (b *Bwv) salt() string {
	return fmt.Sprintf("__PROTECTED__%s%s", b.Secrets.Data.Sync.Profile.ID, types.UserAutoKey)
}

// credentialMode inspects the secrets pulled from the store and reports which
// login path to use. ready is false when the store has not yet yielded a usable
// credential set - typically because kwallet/libsecret is still locked at boot -
// and Bitwarden must not be called with blank credentials (which only earns a
// 4xx).
func credentialMode(secrets map[string][]byte) (useApiKeys, ready bool) {
	hasApiKeys := len(secrets["BW_CLIENTID"]) > 0 && len(secrets["BW_CLIENTSECRET"]) > 0
	hasUserAuth := len(secrets["BW_PASSWORD"]) > 0 && len(secrets["BW_EMAIL"]) > 0
	return hasApiKeys, hasApiKeys || hasUserAuth
}

// credentialPoll is how often a credential store that is not ready is read
// again.
var credentialPoll = 2 * time.Second

// waitForCredentials blocks until the credential store yields a usable
// credential set. Waiting keeps the systemd start job running: exiting would
// fail it, and every unit requiring bwv with it, however soon a restart
// succeeded.
func waitForCredentials() (map[string][]byte, error) {
	for waiting := false; ; waiting = true {
		secrets := config.GetSecrets(false)
		if _, ready := credentialMode(secrets); ready {
			if waiting {
				return secrets, notifyStatus("Unlocking the vault")
			}
			return secrets, nil
		}

		if !waiting {
			log.Println("Credential store not ready, waiting for it to unlock")
			if err := notifyStatus("Waiting for the credential store"); err != nil {
				return nil, err
			}
		}
		time.Sleep(credentialPoll)
	}
}

// notifyStatus reports status to systemd; a no-op outside it.
func notifyStatus(status string) error {
	if _, err := daemon.SdNotify(false, "STATUS="+status); err != nil {
		return fmt.Errorf("could not notify systemd of status: %w", err)
	}
	return nil
}

// Setup the Bitwarden client, first waiting for the credential store to unlock.
// It returns an error rather than exiting so the caller decides how to react -
// the server treats any Setup failure as fatal (systemd restarts it), but this
// keeps the login path testable.
func (b *Bwv) Setup() (*Bwv, error) {
	var (
		err     error
		secrets map[string][]byte
		hashed  string
	)

	if secrets, err = waitForCredentials(); err != nil {
		return nil, err
	}
	useApiKeys, _ := credentialMode(secrets)

	if useApiKeys {
		log.Println("Setting up Bitwarden client using API key login")
		if b.lr, err = b.ApiLogin(secrets); err != nil {
			return nil, err
		}
	} else {
		if hashed, err = b.prelogin(secrets["BW_PASSWORD"], secrets["BW_EMAIL"]); err != nil {
			return nil, err
		}

		if b.lr, err = b.UserLogin(hashed, string(secrets["BW_EMAIL"])); err != nil {
			return nil, err
		}
	}

	var (
		auth = make(chan bool)
		done = make(chan bool)
	)
	go b.reconcile(auth)
	go b.refresh(auth, done, true)
	auth <- true

	// Wait for the first sync to complete before continuing
	// This allows the secret cache to be populated before
	// we try to store the user session when using UserAuth login
	<-done

	if len(hashed) > 0 {
		// The hashed password needs to be stored for re-authentication when the
		// auth token expires. As we don't want to keep asking the user to enter
		// their master password, we encrypt the hashed password with a key
		// derived from the master password salted with a string that is unique
		// to the user and the application.
		var (
			salt     = b.salt()
			key, mac []byte
			mpw      []byte
		)
		if mpw, err = cache.MasterPassword(); err != nil {
			return nil, err
		}

		key, mac, err = crypto.DeriveStretchedMasterKey(mpw, salt, b.lr.KDFInfo)
		memguard.ScrambleBytes(mpw)
		if err != nil {
			return nil, err
		}

		if b.Secrets.Data.Session, err = crypto.EncryptWith([]byte(hashed), types.AesCbc256_HmacSha256_B64, key, mac); err != nil {
			return nil, err
		}
	}

	return b, nil
}

func (b *Bwv) reconcile(auth chan bool) {
	for {
		<-time.After(RECONCILE)
		if b.reconcilePaused.Load() {
			continue
		}

		log.Println("Syncing...")
		if err := b.Sync(); err != nil {
			log.Println(err)
			// In rare occurrences, the bitwarden servers may be
			// unavailable during the re-auth process. If this
			// happens, the re-auth process should sleep for the
			// next hour and try again whilst this process runs
			// more frequently
			if errors.Is(err, transport.ErrUnauthorized{}) {
				auth <- true
			}
		}
	}
}

// refresh the token when it expires
//
// This is run as a go routine and shouldn't be called directly by any other
// function than the Setup() function.
//
// The active channel is used to signal that the token should be refreshed
// immediately and when triggered, will re-authenticate to the Bitwarden server
// to update the Access token and sync the local cache.
func (b *Bwv) refresh(auth, done chan bool, firstRun bool) {
	for {
		select {
		// Refresh the token 5 seconds before it expires to give the client
		// enough time to complete the sync.
		case <-time.After(time.Duration(b.lr.ExpiresIn-5) * time.Second):
			go func() { auth <- true }()
		case <-auth:
			firstRun = b.reauthAndSync(done, firstRun)
		}
	}
}

// reauthAndSync pauses reconciliation, re-authenticates (when a session exists)
// and re-syncs the cache. It returns the (possibly cleared) firstRun flag: on
// the first successful sync it signals done so Setup can return, but if reauth
// fails firstRun is left set so the next cycle retries the handshake rather than
// leaving Setup blocked forever.
func (b *Bwv) reauthAndSync(done chan bool, firstRun bool) bool {
	b.reconcilePaused.Store(true)

	if b.Secrets.Data != nil {
		lr, err := b.reauth()
		if err != nil {
			log.Println(err)
			b.reconcilePaused.Store(false)
			return firstRun
		}
		b.lr = lr
	}

	log.Println("Syncing...")
	if err := b.Sync(); err != nil {
		log.Println(err)
	}

	if firstRun {
		firstRun = false
		done <- true
	}
	b.reconcilePaused.Store(false)

	// Call the autoloader if it has been set
	if b.autoload != nil && *b.autoload != nil {
		*b.autoload <- true
	}
	return firstRun
}

// reauth re-authenticates using whichever credential path applies and returns a
// fresh login response. It never calls log.Fatal: a transient failure (e.g. a
// briefly locked credential store an hour into running) must not take the whole
// long-running service down - the caller logs it and retries next cycle.
func (b *Bwv) reauth() (*types.LoginResponse, error) {
	if b.Secrets.Data.Session.IsZero() {
		log.Println("Refreshing API token...")
		lr, err := b.ApiLogin(config.GetSecrets(false))
		if err != nil {
			return nil, fmt.Errorf("could not refresh API token: %w", err)
		}
		return lr, nil
	}

	log.Println("Refreshing user token...")
	mpw, err := cache.MasterPassword()
	if err != nil {
		return nil, fmt.Errorf("could not read master password: %w", err)
	}

	k, m, err := crypto.DeriveStretchedMasterKey(mpw, b.salt(), b.lr.KDFInfo)
	memguard.ScrambleBytes(mpw)
	if err != nil {
		return nil, fmt.Errorf("could not derive session key: %w", err)
	}

	hashed, err := crypto.DecryptWith(b.Secrets.Data.Session, k, m)
	if err != nil {
		return nil, fmt.Errorf("could not decrypt session token: %w", err)
	}

	lr, err := b.UserLogin(string(hashed), b.Secrets.Data.Sync.Profile.Email)
	if err != nil {
		return nil, fmt.Errorf("could not refresh user token: %w", err)
	}
	return lr, nil
}

// chunk splits a slice into sub-slices of at most size elements for parallel
// processing.
func chunk[T any](slice []T, size int) [][]T {
	var chunks [][]T
	for len(slice) > 0 {
		if len(slice) < size {
			size = len(slice)
		}
		chunks = append(chunks, slice[0:size])
		slice = slice[size:]
	}
	return chunks
}

// normalizeFolder strips the separators Bitwarden tolerates around a folder
// name. Folder names are stored as client-encrypted blobs, so nothing is
// normalised on save: the official clients strip them only when building the
// display tree, with `name.replace(/^\/+|\/+$/g, "")` in
// libs/vault/src/services/vault-filter.service.ts. This mirrors that, so a
// folder saved as "choclab/customers/" resolves the same as
// "choclab/customers".
func normalizeFolder(name string) string {
	return strings.Trim(name, "/")
}

// GetFolder returns the uuid of the folder that matches the path
func (b *Bwv) getFolder(path string) uuid.UUID {
	path = normalizeFolder(path)

	var folders = chunk(b.Secrets.Data.Sync.Folders, CHUNKSIZE)
	var uuidchan = make(chan uuid.UUID, 1)

	var wg sync.WaitGroup
	for _, chunk := range folders {
		wg.Add(1)
		go func(mychunk []types.Folder, path string) {
			defer wg.Done()
			for _, item := range mychunk {
				name, err := b.Secrets.DecryptStr(item.Name)
				if err != nil {
					log.Println(err)
				}
				if err == nil && normalizeFolder(name) == path {
					uuidchan <- item.ID
					break
				}
			}
		}(chunk, path)
	}
	wg.Wait()
	select {
	case id := <-uuidchan:
		return id
	default:
		break
	}
	return uuid.UUID{}
}
