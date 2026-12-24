package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/teslashibe/scarlett-node/internal/config"
	"github.com/teslashibe/scarlett-node/internal/localfs"
	"github.com/teslashibe/scarlett-node/internal/worker"
)

const maxRedditIdentitiesBytes = 32768
const maxRedditIdentities = 100

var errDuplicateRedditIdentity = errors.New("duplicate Reddit account")
var errRedditIdentityUnverified = errors.New("Reddit identity verification required")
var errRedditIdentityMismatch = errors.New("Reddit account identity changed")

// Only Reddit's authenticated MeContext response supplies this private local
// identity. Stamp binds it to the exact token, cookies and proxy bytes checked.
type redditIdentityFile struct {
	Version    int                                      `json:"version"`
	Identities map[string]worker.VerifiedRedditIdentity `json:"identities"`
}

type redditSessionVerifier func(context.Context, worker.RedditSession) (worker.VerifiedRedditIdentity, error)

func validRedditIdentity(identity worker.VerifiedRedditIdentity) bool {
	rawID := strings.TrimPrefix(identity.ID, "t2_")
	if len(rawID) < 1 || len(rawID) > 61 || len(identity.Username) < 1 || len(identity.Username) > 32 || len(identity.Stamp) != 64 {
		return false
	}
	for _, ch := range rawID {
		if !(ch >= 'a' && ch <= 'z') && !(ch >= '0' && ch <= '9') {
			return false
		}
	}
	for _, ch := range identity.Username {
		if ch != '_' && ch != '-' && !(ch >= 'a' && ch <= 'z') && !(ch >= 'A' && ch <= 'Z') && !(ch >= '0' && ch <= '9') {
			return false
		}
	}
	decoded, err := hex.DecodeString(identity.Stamp)
	return err == nil && len(decoded) == sha256.Size && strings.ToLower(identity.Stamp) == identity.Stamp
}

func redditIdentitiesPath(dir string) string { return filepath.Join(dir, "reddit-identities.json") }

func loadRedditIdentities(dir string) (redditIdentityFile, error) {
	f := redditIdentityFile{Version: 1, Identities: map[string]worker.VerifiedRedditIdentity{}}
	raw, err := readLocalFile(redditIdentitiesPath(dir), maxRedditIdentitiesBytes)
	if os.IsNotExist(err) {
		return f, nil
	}
	if err != nil {
		return f, errors.New("cannot read private Reddit identities")
	}
	if !uniqueIdentityJSON(raw) {
		return f, errors.New("invalid private Reddit identities")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&f) != nil || d.Decode(new(any)) != io.EOF || f.Version != 1 || f.Identities == nil || len(f.Identities) > maxRedditIdentities {
		return f, errors.New("invalid private Reddit identities")
	}
	for path, identity := range f.Identities {
		if !validXIdentityPath(path) || !validRedditIdentity(identity) {
			return f, errors.New("invalid private Reddit identities")
		}
	}
	return f, nil
}

func redditCredentialStamp(path string) string { return worker.RedditSessionStamp(path) }

func verifiedRedditIdentity(dir, path string) (worker.VerifiedRedditIdentity, error) {
	f, err := loadRedditIdentities(dir)
	if err != nil {
		return worker.VerifiedRedditIdentity{}, err
	}
	identity := f.Identities[filepath.Clean(path)]
	if !validRedditIdentity(identity) || redditCredentialStamp(path) != identity.Stamp {
		return worker.VerifiedRedditIdentity{}, errRedditIdentityUnverified
	}
	return identity, nil
}

func writeRedditIdentities(dir string, f redditIdentityFile) error {
	if f.Version != 1 || f.Identities == nil || len(f.Identities) > maxRedditIdentities {
		return errors.New("invalid private Reddit identities")
	}
	for path, identity := range f.Identities {
		if !validXIdentityPath(path) || !validRedditIdentity(identity) {
			return errors.New("invalid private Reddit identities")
		}
	}
	raw, err := json.Marshal(f)
	if err != nil || len(raw) > maxRedditIdentitiesBytes {
		return errors.New("private Reddit identities limit exceeded")
	}
	return writeLocalFile(dir, filepath.Base(redditIdentitiesPath(dir)), raw)
}

// Runtime observers take only this lock. CLI commits always take the registry
// lock first, then this lock. No provider request holds either.
func lockRedditIdentities(dir string) (*os.File, error) {
	if localfs.CheckOwnedDir(dir) != nil {
		return nil, errors.New("Reddit identities directory must be private and owned")
	}
	return localfs.LockPrivateWait(filepath.Join(dir, ".reddit-identities.lock"))
}

func pruneRedditIdentities(f *redditIdentityFile, registry accountFile, keep string) {
	active := map[string]bool{filepath.Clean(keep): true}
	for _, account := range registry.Accounts {
		if account.Service == "reddit_read" {
			active[filepath.Clean(account.Path)] = true
		}
	}
	for path := range f.Identities {
		if !active[path] {
			delete(f.Identities, path)
		}
	}
}

func saveRedditIdentity(dir, path string, identity worker.VerifiedRedditIdentity) error {
	path = filepath.Clean(path)
	if !validXIdentityPath(path) || !validRedditIdentity(identity) || redditCredentialStamp(path) != identity.Stamp {
		return errRedditIdentityUnverified
	}
	lock, err := lockRedditIdentities(dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	f, err := loadRedditIdentities(dir)
	if err != nil {
		return err
	}
	if previous := f.Identities[path]; validRedditIdentity(previous) && previous.Stamp == identity.Stamp && previous.ID != identity.ID {
		return errRedditIdentityMismatch
	}
	registry, err := loadAccounts(accountFilePath(dir))
	if err != nil && !os.IsNotExist(err) {
		return errors.New("cannot read private account configuration")
	}
	if err == nil {
		registered := false
		for _, account := range registry.Accounts {
			if account.Service == "reddit_read" && filepath.Clean(account.Path) == path {
				registered = true
			}
		}
		if !registered {
			return errRedditIdentityUnverified
		}
	}
	pruneRedditIdentities(&f, registry, path)
	if redditCredentialStamp(path) != identity.Stamp {
		return errRedditIdentityUnverified
	}
	f.Identities[path] = identity
	return writeRedditIdentities(dir, f)
}

func verifyRedditCredential(ctx context.Context, dir, accountID, path string, verify redditSessionVerifier) (worker.VerifiedRedditIdentity, error) {
	if ctx.Err() != nil {
		return worker.VerifiedRedditIdentity{}, errRedditIdentityUnverified
	}
	session, err := worker.ReadRedditSession(path)
	if err != nil {
		return worker.VerifiedRedditIdentity{}, errors.New("invalid Reddit session")
	}
	stamp := redditCredentialStamp(path)
	if session.Proxy == "" {
		// A session without saved affinity uses the operator's Reddit proxy,
		// numbered from r01-r100 or stable-hashed for a custom local ID.
		session.Proxy, err = config.AccountProxyURL(dir, "reddit_read", accountID)
		if err != nil {
			return worker.VerifiedRedditIdentity{}, errRedditIdentityUnverified
		}
	}
	bounded, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	identity, err := verify(bounded, session)
	if err != nil || bounded.Err() != nil {
		return worker.VerifiedRedditIdentity{}, errors.New("Reddit session verification failed")
	}
	identity.Stamp = stamp
	if !validRedditIdentity(identity) || redditCredentialStamp(path) != identity.Stamp {
		return worker.VerifiedRedditIdentity{}, errRedditIdentityUnverified
	}
	return identity, nil
}

// Legacy registrations have no sidecar yet. Authenticate usable unknown
// sessions before duplicate admission, including their saved sticky proxies.
func verifyRegisteredRedditIdentities(ctx context.Context, dir string, registry accountFile, exclude string, verify redditSessionVerifier) error {
	identities, err := loadRedditIdentities(dir)
	if err != nil {
		return err
	}
	for _, account := range registry.Accounts {
		if ctx.Err() != nil {
			return errRedditIdentityUnverified
		}
		if account.Service != "reddit_read" || account.Path == exclude {
			continue
		}
		stamp := redditCredentialStamp(account.Path)
		if stamp == "" {
			continue
		}
		identity := identities.Identities[filepath.Clean(account.Path)]
		if validRedditIdentity(identity) && identity.Stamp == stamp {
			continue
		}
		identity, err = verifyRedditCredential(ctx, dir, account.ID, account.Path, verify)
		if err != nil {
			return errRedditIdentityUnverified
		}
		if err := saveRedditIdentity(dir, account.Path, identity); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// Caller holds the account-registry and identity locks. Rechecking the live
// registry and stamps closes concurrent add/reconnect and credential-edit races.
func rejectDuplicateRedditIdentity(registry accountFile, identities redditIdentityFile, candidate providerAccount, identity worker.VerifiedRedditIdentity) error {
	for _, account := range registry.Accounts {
		if account.Service != "reddit_read" || account.ID == candidate.ID {
			continue
		}
		stamp := redditCredentialStamp(account.Path)
		if stamp == "" {
			continue
		}
		other := identities.Identities[filepath.Clean(account.Path)]
		if !validRedditIdentity(other) || other.Stamp != stamp {
			return errRedditIdentityUnverified
		}
		if other.ID == identity.ID || strings.EqualFold(other.Username, identity.Username) {
			return errDuplicateRedditIdentity
		}
	}
	return nil
}

func redditAccountError(output io.Writer, err error) error {
	code := "verification_failed"
	if errors.Is(err, errDuplicateRedditIdentity) {
		code = "duplicate_account"
	} else if errors.Is(err, errRedditIdentityMismatch) {
		code = "identity_mismatch"
	}
	if encodeErr := json.NewEncoder(output).Encode(map[string]string{"status": "error", "code": code}); encodeErr != nil {
		return encodeErr
	}
	return errors.New(code)
}

func newOwnedRedditSessionPath(dir, id string) (string, error) {
	path, err := newOwnedAccountDirectory(dir, "reddit_read", id)
	if err != nil {
		return "", err
	}
	return filepath.Join(path, "session.json"), nil
}

func ownedRedditSessionPath(dir, id, path string) bool {
	base := filepath.Join(dir, "accounts", "reddit_read-"+id)
	if !validAccountID(id) || path != filepath.Clean(path) || filepath.Base(path) != "session.json" || localfs.CheckOwnedDir(filepath.Join(dir, "accounts")) != nil || localfs.CheckOwnedDir(base) != nil {
		return false
	}
	parent := filepath.Dir(path)
	if parent == base {
		return true
	}
	name := filepath.Base(parent)
	if filepath.Dir(parent) != base || !strings.HasPrefix(name, "generation-") || len(name) != len("generation-")+48 || localfs.CheckOwnedDir(parent) != nil {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(name, "generation-"))
	return err == nil
}

// replaceRedditSession verifies outside registry locks. The final commit
// compares registration and prior bytes so removal or another reconnect wins.
func replaceRedditSession(dir string, registry accountFile, id string, input io.Reader, output io.Writer, verify redditSessionVerifier) error {
	var account *providerAccount
	for i := range registry.Accounts {
		if registry.Accounts[i].Service == "reddit_read" && registry.Accounts[i].ID == id {
			copy := registry.Accounts[i]
			account = &copy
		}
	}
	if account == nil {
		return errors.New("local account not found")
	}
	if !ownedRedditSessionPath(dir, id, account.Path) {
		return errors.New("only a Reddit session this node saved can be reconnected")
	}
	prior, err := readLocalFile(account.Path, 65536)
	if err != nil {
		return errors.New("cannot read previous Reddit session")
	}
	defer clear(prior)
	priorIdentities, identityErr := loadRedditIdentities(dir)
	if identityErr != nil {
		return redditAccountError(output, identityErr)
	}
	previousIdentity := priorIdentities.Identities[filepath.Clean(account.Path)]
	raw, err := readCredential("", input, output)
	if err != nil {
		return err
	}
	defer clear(raw)
	owner := opaqueLoginID()
	if owner == "" {
		return errors.New("cannot create private staging credentials")
	}
	staging := filepath.Join(filepath.Dir(account.Path), "session.verify-"+owner+".json")
	if err := localfs.WriteAtomic(staging, raw, false); err != nil {
		return errors.New("cannot save private account credentials")
	}
	defer os.Remove(staging)
	verificationCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	identity, err := verifyRedditCredential(verificationCtx, dir, id, staging, verify)
	if err == nil && validRedditIdentity(previousIdentity) && identity.ID != previousIdentity.ID {
		err = errRedditIdentityMismatch
	}
	if err == nil {
		err = verifyRegisteredRedditIdentities(verificationCtx, dir, registry, account.Path, verify)
	}
	if err != nil {
		return redditAccountError(output, err)
	}
	lock, err := lockAccountRegistry(dir)
	if err != nil {
		return errors.New("cannot lock account configuration")
	}
	defer lock.Close()
	current, err := loadAccounts(accountFilePath(dir))
	if err != nil {
		return errors.New("cannot read private account configuration")
	}
	found := false
	for _, candidate := range current.Accounts {
		if candidate.Service == "reddit_read" && candidate.ID == id && candidate == *account {
			found = true
		}
	}
	stored, err := readLocalFile(account.Path, 65536)
	if err != nil || !found || !bytes.Equal(stored, prior) {
		clear(stored)
		return errors.New("account or session changed")
	}
	clear(stored)
	identityLock, err := lockRedditIdentities(dir)
	if err != nil {
		return redditAccountError(output, err)
	}
	defer identityLock.Close()
	if verificationCtx.Err() != nil {
		return redditAccountError(output, verificationCtx.Err())
	}
	identities, err := loadRedditIdentities(dir)
	if err == nil {
		latest := identities.Identities[filepath.Clean(account.Path)]
		if validRedditIdentity(latest) && latest.ID != identity.ID {
			err = errRedditIdentityMismatch
		}
	}
	if err == nil {
		err = rejectDuplicateRedditIdentity(current, identities, *account, identity)
	}
	if err != nil {
		return redditAccountError(output, err)
	}
	pruneRedditIdentities(&identities, current, account.Path)
	identities.Identities[filepath.Clean(account.Path)] = identity
	if err := writeRedditIdentities(dir, identities); err != nil {
		return redditAccountError(output, err)
	}
	if err := localfs.WriteAtomic(account.Path, raw, true); err != nil {
		return errors.New("cannot save private account credentials")
	}
	return json.NewEncoder(output).Encode(map[string]string{"status": "updated"})
}
