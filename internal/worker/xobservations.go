package worker

import "time"

// XRead is the last observed outcome of one operation, never the body or query.
type XRead struct {
	HTTP   int   `json:"http"`
	Code   int   `json:"code,omitempty"`
	Served bool  `json:"served"`
	Gate   bool  `json:"gate,omitempty"`
	At     int64 `json:"at"`
}
type XReads struct {
	Search  *XRead `json:"search,omitempty"`
	Profile *XRead `json:"profile,omitempty"`
	Post    *XRead `json:"post,omitempty"`
	Thread  *XRead `json:"thread,omitempty"`
}

func (a *xAccount) observeRead(w *xWarm, op string, b *xBinding, served bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sent == 0 {
		return
	}
	r := &XRead{At: time.Now().Unix(), Served: served}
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
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.current == nil || a.current.identity != w.identity || w.identity.Stamp == "" {
		return
	}
	if a.readIdentity != w.identity {
		a.reads = XReads{}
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
func (c *XClients) ObservedReads(path string, id VerifiedXIdentity) XReads {
	c.mu.Lock()
	a := c.accounts[path]
	c.mu.Unlock()
	if a == nil || id.Stamp == "" {
		return XReads{}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.readIdentity != id {
		return XReads{}
	}
	return a.reads
}
