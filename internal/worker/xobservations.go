package worker

import "time"

// ProviderRead is the last observed outcome of one operation, never the body or query.
type ProviderRead struct {
	HTTP   int   `json:"http"`
	Code   int   `json:"code,omitempty"`
	Served bool  `json:"served"`
	Gate   bool  `json:"gate,omitempty"`
	At     int64 `json:"at"`
}

// ProviderReads is bounded by the provider's public operation catalog.
type ProviderReads struct {
	SearchRestUntil  int64         `json:"search_rest_until,omitempty"`
	WarmupStage      string        `json:"warmup_stage,omitempty"`
	WarmupDay        int           `json:"warmup_day,omitempty"`
	DayReads         int           `json:"day_reads,omitempty"`
	DayLimit         int           `json:"day_limit,omitempty"`
	SubredditSearch  *ProviderRead `json:"subreddit_search,omitempty"`
	SubredditListing *ProviderRead `json:"subreddit_listing,omitempty"`
	PostInfo         *ProviderRead `json:"post_info,omitempty"`
	PostComments     *ProviderRead `json:"post_comments,omitempty"`
	Search           *ProviderRead `json:"search,omitempty"`
	Profile          *ProviderRead `json:"profile,omitempty"`
	Post             *ProviderRead `json:"post,omitempty"`
	Thread           *ProviderRead `json:"thread,omitempty"`
}

func (a *xAccount) observeRead(w *xWarm, op string, b *xBinding, served bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sent == 0 {
		return
	}
	r := &ProviderRead{At: time.Now().Unix(), Served: served}
	if b.next == b.sent && b.answer != nil {
		r.HTTP = b.answer.status
		switch b.answer.verdict() {
		case xVerdictAccountSuspended:
			r.Code = 64
		case xVerdictLocked:
			r.Code = 326
		case xVerdictSuspended:
			r.Gate = true
		}
	}
	// A successful decode of a denial is not a successful read.
	r.Served = r.Served && !r.Gate && r.Code == 0 && r.HTTP >= 200 && r.HTTP < 300
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.current == nil || a.current.identity != w.identity || w.identity.Stamp == "" {
		return
	}
	if a.readIdentity != w.identity {
		a.reads = ProviderReads{}
		a.readIdentity = w.identity
	}
	switch op {
	case "search":
		a.reads.Search = r
	case "profile":
		a.reads.Profile = r
	case "post":
		a.reads.Post = r
	case "thread":
		a.reads.Thread = r
	}
}

// ObservedReads returns immutable samples only for this login.
func (c *XClients) ObservedReads(path string, id VerifiedXIdentity) ProviderReads {
	c.mu.Lock()
	a := c.accounts[path]
	c.mu.Unlock()
	if a == nil || id.Stamp == "" {
		return ProviderReads{}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.readIdentity != id {
		return ProviderReads{}
	}
	return a.reads
}
