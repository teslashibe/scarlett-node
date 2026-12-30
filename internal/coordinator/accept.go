package coordinator

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"
)

type LeaseAcceptance struct {
	Version          string `json:"version"`
	State            string `json:"state"`
	FundingAuthority string `json:"funding_authority"`
	Lease            Lease  `json:"lease"`
}

const (
	MaxXOfferLifetime      = 300 * time.Second
	MaxRedditOfferLifetime = 300 * time.Second
	MaxWebOfferLifetime    = 300 * time.Second
)

func OfferLifetime(service string) time.Duration {
	switch service {
	case "web":
		return MaxWebOfferLifetime
	case "x_read":
		return MaxXOfferLifetime
	case "reddit_read":
		return MaxRedditOfferLifetime
	}
	return 0
}

const acceptRetries = 3

const acceptRetryMargin = 30 * time.Second

const acceptRateLimitWait = 2 * time.Second

type noAcceptRetry struct{}

func WithoutAcceptRetry(ctx context.Context) context.Context {
	return context.WithValue(ctx, noAcceptRetry{}, true)
}

func acceptRetryAfter(err error) (time.Duration, bool) {
	var status *StatusError
	switch {
	case !errors.As(err, &status):
		return 0, false
	case status.Status == http.StatusServiceUnavailable && (status.Code == "dispatch_busy" || status.Code == "network_unavailable"):
		return max(status.RetryAfter, MinRetryAfter), true
	case status.Status == http.StatusTooManyRequests && status.Code == "rate_limited" && status.RetryAfter > 0 && status.RetryAfter <= acceptRateLimitWait:
		return status.RetryAfter, true
	}
	return 0, false
}

type acceptInDoubt struct{ err error }

func (e *acceptInDoubt) Error() string { return e.err.Error() }
func (e *acceptInDoubt) Unwrap() error { return e.err }

func AcceptRefused(err error) bool {
	var doubt *acceptInDoubt
	var status *StatusError
	if errors.As(err, &doubt) || !errors.As(err, &status) {
		return false
	}
	switch status.Status {
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusNotFound, http.StatusConflict, http.StatusTooManyRequests:
		return true
	}
	return false
}

const OfferClockSkew = 5 * time.Second

func digest(value string) bool {
	raw, err := hex.DecodeString(value)
	return err == nil && len(raw) == 32 && hex.EncodeToString(raw) == value
}

func ValidOffer(offer Lease, now time.Time) error {
	if !offer.AcceptanceRequired || offer.Version != Version || offer.VerifierToken != "" || !digest(offer.RequestSHA256) || !digest(offer.SignedJobID) || (offer.ServiceType != "x_read" && offer.ServiceType != "reddit_read" && offer.ServiceType != "web") || !offer.LeaseDeadline.After(now) || offer.LeaseDeadline.After(now.Add(OfferLifetime(offer.ServiceType)+OfferClockSkew)) || !offer.SettlementDeadline.Equal(offer.LeaseDeadline) {
		return errors.New("invalid community offer")
	}
	if offer.WebPrewarmBrowser && (offer.ServiceType != "web" || offer.WebRequest == nil || offer.WebRequest.Mode != "") {
		return errors.New("invalid community offer")
	}
	return nil
}

func (c *Client) Accept(ctx context.Context, offer Lease) (Lease, error) {
	u, err := url.Parse(c.Origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || c.Credential == "" {
		return Lease{}, errors.New("funded acceptance requires the configured HTTPS coordinator")
	}
	if err := ValidOffer(offer, time.Now()); err != nil {
		return Lease{}, err
	}
	path, err := JobPath(offer.JobID, "accept")
	if err != nil {
		return Lease{}, err
	}
	ctx, cancel := context.WithDeadline(ctx, offer.LeaseDeadline)
	defer cancel()
	body := struct {
		Version       string `json:"version"`
		Attempt       string `json:"attempt"`
		Fence         string `json:"fence"`
		RequestSHA256 string `json:"request_sha256"`
		TermsSHA256   string `json:"terms_sha256"`
	}{Version, offer.Attempt, offer.Fence, offer.RequestSHA256, offer.SignedJobID}
	var reply LeaseAcceptance
	var status int
	retries := acceptRetries
	if ctx.Value(noAcceptRetry{}) != nil {
		retries = 0
	}
	inDoubt := false
tries:
	for retry := 0; ; retry++ {
		reply = LeaseAcceptance{}
		status, err = c.Post(ctx, path, body, &reply)
		var refused *StatusError
		if errors.As(err, &refused) && refused.Status == http.StatusServiceUnavailable && refused.Code == "network_unavailable" {
			inDoubt = true
		}
		after, retryable := acceptRetryAfter(err)
		if !retryable || retry == retries {
			break
		}
		wait := RetryAfterWait(after)
		if c.retryWait != nil {
			wait = c.retryWait(after)
		}
		if time.Now().Add(wait).After(offer.LeaseDeadline.Add(-acceptRetryMargin)) {
			break
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			break tries
		case <-timer.C:
		}
	}
	if err != nil {
		if inDoubt {
			err = &acceptInDoubt{err}
		}
		return Lease{}, err
	}
	if status != http.StatusOK || reply.Version != Version || reply.State != "leased" || reply.FundingAuthority != "production_receipt" || !digest(reply.Lease.VerifierToken) || !reply.Lease.LeaseDeadline.After(time.Now()) {
		return Lease{}, errors.New("funded acceptance is unavailable or invalid")
	}
	token := reply.Lease.VerifierToken
	reply.Lease.VerifierToken = ""

	prewarm := offer.WebPrewarmBrowser
	offer.WebPrewarmBrowser, reply.Lease.WebPrewarmBrowser = false, false
	want, err := json.Marshal(offer)
	if err != nil {
		return Lease{}, err
	}
	got, err := json.Marshal(reply.Lease)
	if err != nil || string(want) != string(got) {
		return Lease{}, errors.New("accepted terms differ from offered work")
	}
	reply.Lease.VerifierToken = token
	reply.Lease.WebPrewarmBrowser = prewarm
	return reply.Lease, nil
}
