package coordinator

import (
	"context"
	"slices"
	"sync"

	"github.com/google/uuid"
)

const MaxLeasesPerReply = 8

const MaxOffersSeen = 64

type OfferRef struct {
	JobID   string `json:"job_id"`
	Attempt string `json:"attempt"`
}

type OfferAttempt struct {
	JobID, Attempt, Fence string
}

func canonicalUUID(value string) bool {
	id, err := uuid.Parse(value)
	return err == nil && id != uuid.Nil && id.String() == value
}

type offersSeen struct {
	mu   sync.Mutex
	refs []OfferRef
}

func (s *offersSeen) record(refs ...OfferRef) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ref := range refs {
		if !canonicalUUID(ref.JobID) || !canonicalUUID(ref.Attempt) || slices.Contains(s.refs, ref) {
			continue
		}
		s.refs = append(s.refs, ref)
	}
	if extra := len(s.refs) - MaxOffersSeen; extra > 0 {
		s.refs = slices.Clone(s.refs[extra:])
	}
}

func (s *offersSeen) take() []OfferRef {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.refs
	s.refs = nil
	if out == nil {
		out = []OfferRef{}
	}
	return out
}

func (s *offersSeen) restore(refs []OfferRef) {
	if len(refs) == 0 {
		return
	}
	s.mu.Lock()
	newer := s.refs
	s.refs = nil
	s.mu.Unlock()
	s.record(append(slices.Clone(refs), newer...)...)
}

const (
	RejectInvalidOffer = "invalid_offer"

	RejectDraining = "draining"

	RejectNoSlot = "no_slot"

	RejectNoAccount = "no_account"

	RejectBusy = "busy"

	RejectOther = "other"
)

type Rejection struct {
	Version string `json:"version"`
	Attempt string `json:"attempt"`
	Fence   string `json:"fence"`
	Reason  string `json:"reason"`
}

func (c *Client) Reject(ctx context.Context, offer OfferAttempt, reason string) error {
	path, err := JobPath(offer.JobID, "reject")
	if err != nil {
		return err
	}
	if c.stats != nil {
		c.stats.rejections.Add(1)
	}
	_, err = c.Post(ctx, path, Rejection{Version: Version, Attempt: offer.Attempt, Fence: offer.Fence, Reason: reason}, nil)
	return err
}

func (l Lease) OfferAttempt() OfferAttempt {
	return OfferAttempt{JobID: l.JobID, Attempt: l.Attempt, Fence: l.Fence}
}
