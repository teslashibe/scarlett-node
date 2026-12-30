package main

import (
	"maps"
	"sync"

	"github.com/teslashibe/scarlett-node/internal/attempts"
)

func inheritedPending(pending func() ([]attempts.Record, error), inherited map[string]bool) func() ([]attempts.Record, error) {
	var mu sync.Mutex
	remaining := maps.Clone(inherited)
	return func() ([]attempts.Record, error) {
		mu.Lock()
		defer mu.Unlock()
		if len(remaining) == 0 {
			return nil, nil
		}
		records, err := pending()
		if err != nil {
			return nil, err
		}
		out := []attempts.Record{}
		still := map[string]bool{}
		for _, record := range records {
			if remaining[record.Key()] {
				out = append(out, record)
				still[record.Key()] = true
			}
		}
		remaining = still
		return out, nil
	}
}

func (p *servicePool) refreshXRecovery() {
	p.xRecoveryIdentities = map[string]bool{}
	p.xRecoveryUnknown = false
	if p.xRecovery == nil {
		return
	}
	records, err := p.xRecovery()
	if err != nil {
		p.xRecoveryUnknown = true
		return
	}
	for _, record := range records {
		if record.NoProvider {
			continue
		}
		if record.ProviderService == "reddit_read" || record.ProviderService == "web" {
			continue
		}
		if record.ProviderService != "x_read" || record.ProviderAccountID == "" {
			p.xRecoveryUnknown = true
			continue
		}
		a := p.accounts["x_read:"+record.ProviderAccountID]
		if a == nil || a.removed || a.identity.ID == "" {
			p.xRecoveryUnknown = true
			continue
		}

		p.xRecoveryUnknown = true
		p.xRecoveryIdentities[a.identity.ID] = true
	}
}

func (p *servicePool) xRecoveryHolds(a *pooledAccount) bool {
	return p.xRecoveryUnknown || p.xRecoveryIdentities[a.identity.ID]
}
