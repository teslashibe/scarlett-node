package worker

import "time"

// NextEligibility exposes only a scheduling deadline for one already verified
// local identity. Domain state survives removal while quota or jobs retain it.
// A missing domain has no observed quota floor; cold-client admission remains
// governed by the account pool's credential and identity checks. A rest that
// an X refusal of the identity started also holds it back (xrefusal.go).
func (c *XClients) NextEligibility(id, operation string, now time.Time) time.Time {
	op := XGraphQLOperation(operation)
	c.mu.Lock()
	domain := c.identities[id]
	refused := time.Time{}
	if domain != nil {
		refused = domain.refusal.until(op)
	}
	c.mu.Unlock()
	if domain == nil {
		return now
	}
	at := domain.pacing.Eligibility(c.gap(), now, op).At
	if refused.After(at) {
		// X refused this identity (xrefusal.go): it rests past its quota.
		at = refused
	}
	return at
}

func XGraphQLOperation(operation string) string {
	switch operation {
	case "search":
		return "SearchTimeline"
	case "profile":
		return "UserByScreenName"
	case "post":
		return "TweetResultByRestId"
	case "thread":
		return "TweetDetail"
	}
	return ""
}
