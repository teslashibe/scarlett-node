package coordinator

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const Version = "node-v2"

const maxReplyBytes = 144 << 10

const maxHeartbeatReplyBytes = MaxLeasesPerReply*maxReplyBytes + 8<<10

type PairReply struct {
	Version        string `json:"version"`
	NodeID         string `json:"node_id"`
	SupplierPubkey string `json:"supplier_pubkey"`
	Credential     string `json:"credential"`
}

type Lease struct {
	Version            string          `json:"version"`
	ServiceType        string          `json:"service_type,omitempty"`
	JobID              string          `json:"job_id"`
	SignedJobID        string          `json:"signed_job_id"`
	Profile            string          `json:"profile"`
	ModelID            string          `json:"model_id"`
	Prompt             string          `json:"prompt"`
	MaxInputTokens     int             `json:"max_input_tokens"`
	MaxOutputTokens    int             `json:"max_output_tokens"`
	InputSHA256        string          `json:"input_sha256"`
	Attempt            string          `json:"attempt"`
	Fence              string          `json:"fence"`
	LeaseDeadline      time.Time       `json:"lease_deadline"`
	SettlementDeadline time.Time       `json:"settlement_deadline"`
	CodexPayload       json.RawMessage `json:"codex_payload,omitempty"`
	VerifierToken      string          `json:"verifier_token,omitempty"`
	XRequest           *XRequest       `json:"x_request,omitempty"`
	XPayload           json.RawMessage `json:"x_payload,omitempty"`
	RedditRequest      *RedditRequest  `json:"reddit_request,omitempty"`
	RedditPayload      json.RawMessage `json:"reddit_payload,omitempty"`
	WebRequest         *WebRequest     `json:"web_request,omitempty"`
	WebPayload         json.RawMessage `json:"web_payload,omitempty"`
	WebPrewarmBrowser  bool            `json:"web_prewarm_browser,omitempty"`
	AcceptanceRequired bool            `json:"acceptance_required,omitempty"`
	RequestSHA256      string          `json:"request_sha256,omitempty"`
}

const MaxXSearchPages = 10

type XRequest struct {
	Operation string `json:"operation"`
	Query     string `json:"query,omitempty"`
	Username  string `json:"username,omitempty"`
	PostID    string `json:"post_id,omitempty"`
	Count     int    `json:"count,omitempty"`
	Pages     int    `json:"pages,omitempty"`
}

type WebRequest struct {
	Operation string      `json:"operation"`
	URL       string      `json:"url"`
	Mode      string      `json:"mode,omitempty"`
	Browser   *WebBrowser `json:"browser,omitempty"`
}

type WebBrowser struct {
	Wait           string `json:"wait"`
	WaitMS         int    `json:"wait_ms"`
	WaitSelector   string `json:"wait_selector,omitempty"`
	TimeoutMS      int    `json:"timeout_ms"`
	BlockResources bool   `json:"block_resources"`
	SolveChallenge bool   `json:"solve_challenge"`
}

type ActiveLease struct {
	JobID   string `json:"job_id"`
	Attempt string `json:"attempt"`
	Fence   string `json:"fence"`
}

func (l ActiveLease) Valid() bool {
	return canonicalUUID(l.JobID) && canonicalUUID(l.Attempt) && canonicalUUID(l.Fence)
}

type ServiceHealth struct {
	Kind                  string                  `json:"kind"`
	State                 string                  `json:"state"`
	Capacity              int                     `json:"capacity"`
	InFlight              int                     `json:"in_flight"`
	LastErrorCode         string                  `json:"last_error_code,omitempty"`
	ActiveLeases          []ActiveLease           `json:"active_leases,omitempty"`
	ConfiguredCapacity    *int                    `json:"configured_capacity,omitempty"`
	RunnableCapacity      *int                    `json:"runnable_capacity,omitempty"`
	ActiveAccounts        *int                    `json:"active_accounts,omitempty"`
	ReadyAccounts         *int                    `json:"ready_accounts,omitempty"`
	CoolingAccounts       *int                    `json:"cooling_accounts,omitempty"`
	NextReadyAt           *time.Time              `json:"next_ready_at,omitempty"`
	OperationAvailability []OperationAvailability `json:"operation_availability,omitempty"`
	MaxInputBytes         int                     `json:"max_input_bytes,omitempty"`
	MaxOutputTokens       int                     `json:"max_output_tokens,omitempty"`
	Models                []string                `json:"models,omitempty"`
	ProofModes            []string                `json:"proof_modes,omitempty"`
	Egress                string                  `json:"egress,omitempty"`
	Browser               *BrowserHealth          `json:"browser,omitempty"`
}

type BrowserHealth struct {
	State     string   `json:"state"`
	Reason    string   `json:"reason,omitempty"`
	Capacity  int      `json:"capacity"`
	InFlight  int      `json:"in_flight"`
	Version   string   `json:"version,omitempty"`
	KillBytes int64    `json:"kill_bytes,omitempty"`
	Solvers   []string `json:"solvers,omitempty"`
}

type OperationAvailability struct {
	Operation        string     `json:"operation"`
	RunnableCapacity int        `json:"runnable_capacity"`
	NextReadyAt      *time.Time `json:"next_ready_at,omitempty"`
}

type Proven struct {
	Version string `json:"version"`
	Attempt string `json:"attempt"`
	Fence   string `json:"fence"`
}

type Result struct {
	Version           string `json:"version"`
	JobID             string `json:"job_id"`
	Attempt           string `json:"attempt"`
	Fence             string `json:"fence"`
	InputSHA256       string `json:"input_sha256"`
	OutputSHA256      string `json:"output_sha256"`
	Output            string `json:"output"`
	ResolvedModelID   string `json:"resolved_model_id"`
	InputTokens       int    `json:"input_tokens"`
	CachedInputTokens *int   `json:"cached_input_tokens,omitempty"`
	OutputTokens      int    `json:"output_tokens"`
	DurationMS        int64  `json:"duration_ms"`
	UsageAvailable    bool   `json:"usage_available"`
	UsageSource       string `json:"usage_source"`
	ExecutionMode     string `json:"execution_mode"`
}

type Failure struct {
	Version       string `json:"version"`
	Attempt       string `json:"attempt"`
	Fence         string `json:"fence"`
	Code          string `json:"code"`
	Stage         string `json:"stage,omitempty"`
	ObservedBytes int64  `json:"observed_bytes,omitempty"`
}

type Heartbeat struct {
	Version     string          `json:"version"`
	NodeID      string          `json:"node_id"`
	Profile     string          `json:"profile"`
	State       string          `json:"state"`
	Bid         int64           `json:"bid"`
	Capacity    int             `json:"capacity"`
	Services    []ServiceHealth `json:"services,omitempty"`
	WaitSeconds int             `json:"wait_seconds"`
	OffersSeen  []OfferRef      `json:"offers_seen"`
}

const HeartbeatWaitSeconds = 20

const HeartbeatHoldJitter = 2 * time.Second

const HeartbeatGrace = 3 * time.Second

type Challenge struct {
	Version   string    `json:"version"`
	Nonce     string    `json:"nonce"`
	ExpiresAt time.Time `json:"expires_at"`
}

type ChallengeEcho struct {
	Version string `json:"version"`
	NodeID  string `json:"node_id"`
	Nonce   string `json:"nonce"`
}

type HeartbeatReply struct {
	Leases     []Lease        `json:"leases"`
	Node       *NodeHealth    `json:"node,omitempty"`
	Challenge  *Challenge     `json:"challenge,omitempty"`
	Unreadable []OfferAttempt `json:"-"`
	RetryAfter time.Duration  `json:"-"`
}

type NodeHealth struct {
	MissedStreak int        `json:"missed_streak"`
	SuspectUntil *time.Time `json:"suspect_until"`
}

var ErrHeartbeatRejected = errors.New("coordinator rejected the heartbeat")

var ErrInvalidResponse = errors.New("invalid coordinator response")

const (
	MinRetryAfter = time.Second
	MaxRetryAfter = 60 * time.Second
)

type ErrorReply struct {
	Error ErrorDetail `json:"error"`
}

type ErrorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type StatusError struct {
	Status     int
	Code       string
	RetryAfter time.Duration
}

func (e *StatusError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("coordinator HTTP %d %s", e.Status, e.Code)
	}
	return fmt.Sprintf("coordinator HTTP %d", e.Status)
}

const maxErrorBytes = 4 << 10

func statusError(resp *http.Response) error {
	e := &StatusError{Status: resp.StatusCode, RetryAfter: retryAfter(resp.Header, time.Now())}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxErrorBytes+1))
	var reply ErrorReply
	if err == nil && len(data) <= maxErrorBytes && json.Unmarshal(data, &reply) == nil && errorCode(reply.Error.Code) {
		e.Code = reply.Error.Code
	}
	return e
}

func errorCode(code string) bool {
	if code == "" || len(code) > 64 {
		return false
	}
	for _, r := range code {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_' {
			return false
		}
	}
	return true
}

func retryAfter(header http.Header, now time.Time) time.Duration {
	value := strings.TrimSpace(header.Get("Retry-After"))
	if value == "" {
		return 0
	}
	var wait time.Duration
	seconds, err := strconv.ParseUint(value, 10, 64)
	switch {
	case err == nil:
		wait = time.Duration(min(seconds, uint64(MaxRetryAfter/time.Second))) * time.Second
	case errors.Is(err, strconv.ErrRange):
		wait = MaxRetryAfter
	default:
		at, err := http.ParseTime(value)
		if err != nil {
			return 0
		}
		wait = at.Sub(now)
	}
	return min(max(wait, MinRetryAfter), MaxRetryAfter)
}

func RetryAfterWait(retryAfter time.Duration) time.Duration {
	if retryAfter <= 0 {
		return 0
	}
	return retryAfter + rand.N(retryAfter/2+1)
}

func (c *Client) Poll(ctx context.Context, h Heartbeat) (HeartbeatReply, error) {
	if c.seen == nil {
		c.seen = &offersSeen{}
	}
	h.OffersSeen = c.seen.take()
	var wire struct {
		Leases    []json.RawMessage `json:"leases"`
		Node      *NodeHealth       `json:"node"`
		Challenge *Challenge        `json:"challenge"`
	}
	pollCtx, cancel := context.WithTimeout(ctx, c.heartbeatTimeout(h.WaitSeconds))
	defer cancel()
	status, header, err := c.post(pollCtx, "/api/node/v1/heartbeat", h, &wire, true)
	if status != http.StatusOK {
		c.seen.restore(h.OffersSeen)
	}
	if status == http.StatusBadRequest || status == http.StatusRequestEntityTooLarge {
		return HeartbeatReply{}, fmt.Errorf("%w: %w", ErrHeartbeatRejected, err)
	}
	if err != nil {
		return HeartbeatReply{}, err
	}
	if status != http.StatusOK {
		return HeartbeatReply{}, fmt.Errorf("%w: heartbeat status %d", ErrInvalidResponse, status)
	}
	reply := HeartbeatReply{Leases: []Lease{}, Node: wire.Node, Challenge: wire.Challenge, RetryAfter: retryAfter(header, time.Now())}
	refs := make([]OfferRef, 0, len(wire.Leases))
	for _, raw := range wire.Leases {
		var id struct {
			JobID   string `json:"job_id"`
			Attempt string `json:"attempt"`
			Fence   string `json:"fence"`
		}
		_ = json.Unmarshal(raw, &id)
		refs = append(refs, OfferRef{JobID: id.JobID, Attempt: id.Attempt})
		var l Lease
		if json.Unmarshal(raw, &l) != nil {
			reply.Unreadable = append(reply.Unreadable, OfferAttempt{JobID: id.JobID, Attempt: id.Attempt, Fence: id.Fence})
			continue
		}
		reply.Leases = append(reply.Leases, l)
	}
	c.seen.record(refs...)
	if reply.Challenge == nil {
		return reply, nil
	}
	challenge := reply.Challenge
	origin, err := url.Parse(c.Origin)
	if err != nil || !c.allowEcho(origin) || h.NodeID == "" || h.Version != Version {
		return HeartbeatReply{}, errors.New("challenge echo is not allowed for this coordinator")
	}
	nonce, err := hex.DecodeString(challenge.Nonce)
	if err != nil || len(nonce) != 32 || hex.EncodeToString(nonce) != challenge.Nonce || challenge.Version != Version || !challenge.ExpiresAt.After(time.Now()) {
		return HeartbeatReply{}, errors.New("invalid or expired challenge")
	}
	echoCtx, cancel := context.WithDeadline(ctx, challenge.ExpiresAt)
	defer cancel()
	status, err = c.Post(echoCtx, "/api/node/v1/challenge/echo", ChallengeEcho{Version: Version, NodeID: h.NodeID, Nonce: challenge.Nonce}, nil)
	if err != nil {
		return HeartbeatReply{}, err
	}
	if status != http.StatusNoContent {
		return HeartbeatReply{}, errors.New("unexpected challenge echo status")
	}
	return reply, nil
}

type Client struct {
	Origin              string
	Credential          string
	EchoUnqualifiedHTTP bool
	HTTP                *http.Client
	heartbeatGrace      time.Duration
	retryWait           func(retryAfter time.Duration) time.Duration
	uploadBackoff       []time.Duration
	uploadRetryBudget   time.Duration
	release             *releaseState
	seen                *offersSeen
	stats               *clientStats
}

func (c *Client) heartbeatTimeout(waitSeconds int) time.Duration {
	grace := HeartbeatGrace
	if c.heartbeatGrace > 0 {
		grace = c.heartbeatGrace
	}
	hold := time.Duration(max(waitSeconds, 0)) * time.Second
	if waitSeconds >= HeartbeatWaitSeconds {
		hold += HeartbeatHoldJitter
	}
	return hold + grace
}

func (c *Client) allowEcho(origin *url.URL) bool {
	if c == nil || origin == nil || c.Credential == "" {
		return false
	}
	host := origin.Hostname()
	switch {
	case origin.Scheme == "https":
		return true
	case origin.Scheme == "http" && c.EchoUnqualifiedHTTP:
		return true
	case origin.Scheme == "http" && (host == "127.0.0.1" || host == "localhost" || host == "::1"):
		return true
	default:
		return false
	}
}

func New(origin, credential string) *Client {
	return newClient(origin, credential, nil)
}

func newClient(origin, credential string, tlsConfig *tls.Config) *Client {
	return &Client{Origin: origin, Credential: credential, release: &releaseState{}, seen: &offersSeen{}, stats: &clientStats{},
		HTTP: &http.Client{Timeout: 10 * time.Second, Transport: newCoordinatorTransport(tlsConfig), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (c *Client) Post(ctx context.Context, path string, body any, out any) (int, error) {
	status, _, err := c.post(ctx, path, body, out, false)
	return status, err
}

func (c *Client) post(ctx context.Context, path string, body any, out any, longPoll bool) (int, http.Header, error) {
	var raw []byte
	var err error
	if exact, ok := body.(json.RawMessage); ok {
		if !json.Valid(exact) {
			return 0, nil, errors.New("invalid coordinator report")
		}
		raw = exact
	} else {
		raw, err = json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
	}
	if len(raw) > 131072 {
		return 0, nil, errors.New("request too large")
	}
	req, err := http.NewRequestWithContext(c.traced(ctx, longPoll), http.MethodPost, c.Origin+path, bytes.NewReader(raw))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set(NodeVersionHeader, NodeRelease)
	if c.Credential != "" {
		req.Header.Set("Authorization", "Bearer "+c.Credential)
	}
	client := c.HTTP
	limit := int64(maxReplyBytes)
	if longPoll {
		unbounded := *c.HTTP
		unbounded.Timeout = 0
		client = &unbounded
		limit = maxHeartbeatReplyBytes
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, transportError(err)
	}
	defer resp.Body.Close()
	c.observeRelease(resp.Header)
	if resp.StatusCode == http.StatusNoContent {
		return resp.StatusCode, resp.Header, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, resp.Header, statusError(resp)
	}
	if out != nil {
		data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		if err != nil {
			return resp.StatusCode, resp.Header, transportError(err)
		}
		if int64(len(data)) > limit {
			return resp.StatusCode, resp.Header, fmt.Errorf("%w: too large", ErrInvalidResponse)
		}
		if err = json.Unmarshal(data, out); err != nil {
			return resp.StatusCode, resp.Header, ErrInvalidResponse
		}
	}
	return resp.StatusCode, resp.Header, nil
}

func JobPath(id, kind string) (string, error) {
	if id == "" || len(id) > 128 || strings.ContainsAny(id, "/\\?&# \t\n\r") {
		return "", errors.New("invalid job ID")
	}
	return "/api/node/v1/jobs/" + url.PathEscape(id) + "/" + kind, nil
}
