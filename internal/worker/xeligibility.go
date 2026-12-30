package worker

import "time"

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
