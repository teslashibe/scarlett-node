package main

import (
	"os"
	"sort"
	"strings"

	"github.com/teslashibe/scarlett-node/internal/worker"
)

// refreshRedditIdentities binds each current Reddit session to authenticated,
// stamp-bound metadata. Unknown or duplicate identities add no admission slot.
// Caller holds p.mu and has refreshed credential-local health first.
func (p *servicePool) refreshRedditIdentities() {
	p.redditIdentityError = false
	if _, err := loadRedditIdentities(p.config.StateDir); err != nil && !os.IsNotExist(err) {
		p.redditIdentityError = true
	}
	keys := make([]string, 0, len(p.accounts))
	for key, a := range p.accounts {
		if a.spec.Service != "reddit_read" {
			continue
		}
		a.duplicate = false
		if a.removed {
			continue
		}
		identity, err := verifiedRedditIdentity(p.config.StateDir, a.spec.Path)
		if err != nil || worker.RedditSessionStamp(a.spec.Path) != identity.Stamp {
			a.redditIdentity = worker.VerifiedRedditIdentity{}
			continue
		}
		a.redditIdentity = identity
		keys = append(keys, key)
	}
	sort.Strings(keys)
	seen := map[string]bool{}
	for _, key := range keys {
		a := p.accounts[key]
		_, duplicateID := seen[a.redditIdentity.ID]
		name := strings.ToLower(a.redditIdentity.Username)
		_, duplicateName := seen[name]
		a.duplicate = duplicateID || duplicateName
		seen[a.redditIdentity.ID] = true
		seen[name] = true
	}
	if !p.redditIdentityError {
		for _, key := range keys {
			a := p.accounts[key]
			if !a.duplicate && a.redditIdentity.ID != "" && a.entry.state == "configured" && a.entry.restUntil.IsZero() {
				a.entry.state = "ready"
			}
		}
	}
}
