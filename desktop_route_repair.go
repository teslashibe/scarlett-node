package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"

	"github.com/teslashibe/scarlett-node/internal/config"
	"github.com/teslashibe/scarlett-node/internal/worker"
)

// Only offer repairs for copies of r01's exact saved Webshare endpoint.
// Other providers, custom overrides, countries and credentials stay untouched.
type redditRepair struct {
	row        importRow
	prior      worker.VerifiedRedditIdentity
	credential []byte
	endpoint   string
}

func planRedditRepair(dir string, b *routeBook, account providerAccount) (redditRepair, bool) {
	var none redditRepair
	id := account.ID
	if account.Service != "reddit_read" || len(id) < 3 || id[0] != 'r' {
		return none, false
	}
	n, err := strconv.Atoi(id[1:])
	if err != nil || n < 2 || n > maxAccountsForService(account.Service) || fmt.Sprintf("r%02d", n) != id {
		return none, false
	}
	current := b.saved[routeIndex(account.Service, id)]
	owner := b.saved[routeIndex(account.Service, "r01")]
	base := b.bases[account.Service]
	if !current.Override || current.Kind != "webshare" || current.Number == 0 || current.Conflict == "" || current.key != owner.key || base == nil {
		return none, false
	}
	if !ownedRedditSessionPath(dir, id, account.Path) {
		return none, false
	}
	target := b.route(account.Service, id, "")
	if target.Kind != "webshare" || target.Number != current.Number+n-1 || target.Conflict != "" {
		return none, false
	}
	previous, err := verifiedRedditIdentity(dir, account.Path)
	if err != nil {
		return none, false
	}
	s, err := worker.ReadRedditSession(account.Path)
	if err != nil || previous.Stamp != redditCredentialStamp(account.Path) {
		return none, false
	}
	old, err := config.ParseSocialProxy(s.Proxy)
	if err != nil || old == nil || old.URL() != base.URL() {
		return none, false
	}
	u, err := url.Parse(old.URL())
	if err != nil || u.User == nil || !webshareUser.MatchString(u.User.Username()) {
		return none, false
	}
	s.Proxy = base.ForRedditAccount(id).URL()
	raw, err := json.Marshal(s)
	if err != nil {
		return none, false
	}
	// Bind each review to this account, prior bytes and the new endpoint.
	// Applying one row must not invalidate unrelated rows in the same review.
	digest := sha256.New()
	fmt.Fprintf(digest, "reddit-repair-v1%q%q%q%q%q", id, account.Path, previous.Stamp, previous.ID, s.Proxy)
	target.Override = true
	row := importRow{Route: target, Result: "eligible", Stamp: fmt.Sprintf("%x", digest.Sum(nil))}
	return redditRepair{row: row, credential: raw, endpoint: s.Proxy, prior: previous}, true
}

// The account must still match the reviewed identity before any network I/O.
// Normal reconnect validates the new route, checks the identity and compares
// the prior bytes under the registry lock before it can replace anything.
func (p redditRepair) apply(dir string, reg accountFile, account providerAccount, verify redditSessionVerifier) string {
	first := true
	changed := false
	bound := func(ctx context.Context, s worker.RedditSession) (worker.VerifiedRedditIdentity, error) {
		if first {
			first = false
			prior, err := verifiedRedditIdentity(dir, account.Path)
			if err != nil || prior != p.prior || s.Proxy != p.endpoint {
				changed = true
				return worker.VerifiedRedditIdentity{}, errConnection
			}
		}
		return verify(ctx, s)
	}
	err := replaceRedditSession(dir, reg, account.ID, bytes.NewReader(p.credential), &bytes.Buffer{}, bound)
	if changed {
		return "changed"
	}
	current, readErr := verifiedRedditIdentity(dir, account.Path)
	if readErr != nil || current.ID != p.prior.ID {
		return "check"
	}
	if err != nil {
		if current.Stamp == p.prior.Stamp {
			return "failed"
		}
		return "check"
	}
	saved, readErr := worker.ReadRedditSession(account.Path)
	if readErr != nil || saved.Proxy != p.endpoint {
		return "check"
	}
	return "repaired"
}
