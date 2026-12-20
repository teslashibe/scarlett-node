package x

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const maxResponseBody = 10 << 20 // 10 MB

var errResponseDecode = errors.New("x: response decode failed")

// graphqlGET executes an authenticated GraphQL GET request with retries.
func (c *Client) graphqlGET(ctx context.Context, operationName string, variables map[string]interface{}) (json.RawMessage, error) {
	return c.graphqlGETDecode(ctx, operationName, variables, nil)
}

// graphqlGETDecode executes an authenticated GraphQL GET request and runs an
// optional payload decoder inside the observed response_decode span once HTTP
// status validation succeeds.
func (c *Client) graphqlGETDecode(ctx context.Context, operationName string, variables map[string]interface{}, decode func(json.RawMessage) error) (json.RawMessage, error) {
	qid := c.queryID(operationName)
	if qid == "" {
		return nil, fmt.Errorf("%w: no queryId registered for %q", ErrInvalidParams, operationName)
	}

	varsJSON, err := json.Marshal(variables)
	if err != nil {
		return nil, fmt.Errorf("%w: marshalling variables: %v", ErrInvalidParams, err)
	}

	featsJSON, err := json.Marshal(c.features)
	if err != nil {
		return nil, fmt.Errorf("%w: marshalling features: %v", ErrInvalidParams, err)
	}

	attempts := c.maxRetries
	if attempts < 1 {
		attempts = 1
	}

	var lastErr error
	for i := 0; i < attempts; i++ {
		if i > 0 {
			wait := retryWait(lastErr, c.retryBase, i)
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(wait):
			}
		}

		data, err := c.doGraphQLGETDecode(ctx, qid, operationName, varsJSON, featsJSON, decode)
		if err == nil {
			return data, nil
		}

		if isNonRetriable(err) || errors.Is(err, errResponseDecode) {
			return nil, err
		}
		lastErr = err
	}
	return nil, lastErr
}

// graphqlPOST executes an authenticated GraphQL POST request. Any GraphQL
// error in the response fails the call.
func (c *Client) graphqlPOST(ctx context.Context, operationName string, variables map[string]interface{}) (json.RawMessage, error) {
	body, envelope, err := c.graphqlPOSTEnvelope(ctx, operationName, variables)
	if err != nil {
		return nil, err
	}
	return writeGQLData(body, envelope)
}

// graphqlPOSTEnvelope sends one GraphQL POST and returns the decoded envelope
// with its errors unapplied, for callers that must read data next to errors.
func (c *Client) graphqlPOSTEnvelope(ctx context.Context, operationName string, variables map[string]interface{}) ([]byte, gqlResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, gqlResponse{}, errors.Join(errWriteNotAttempted, err)
	}
	qid := c.queryID(operationName)
	if qid == "" {
		return nil, gqlResponse{}, fmt.Errorf("%w: no queryId registered for %q", ErrInvalidParams, operationName)
	}

	// Writes are never retried: after a transport failure the server outcome is
	// unknown, and retrying could publish duplicate content.
	return c.doGraphQLPOST(ctx, qid, operationName, variables)
}

// retryWait returns the duration to sleep before the next retry. If the
// previous error was a 429 with a Wait duration, uses that; otherwise
// falls back to exponential backoff.
func retryWait(lastErr error, base time.Duration, attempt int) time.Duration {
	var rle *RateLimitError
	if errors.As(lastErr, &rle) && rle.Wait > 0 {
		return rle.Wait
	}
	return base * time.Duration(math.Pow(2, float64(attempt-1)))
}

// doGraphQLGET performs a single GraphQL GET request.
func (c *Client) doGraphQLGET(ctx context.Context, qid, operationName string, varsJSON, featsJSON []byte) (result json.RawMessage, err error) {
	return c.doGraphQLGETDecode(ctx, qid, operationName, varsJSON, featsJSON, nil)
}

func (c *Client) doGraphQLGETDecode(ctx context.Context, qid, operationName string, varsJSON, featsJSON []byte, decode func(json.RawMessage) error) (result json.RawMessage, err error) {
	if err := c.waitForGap(ctx, operationName); err != nil {
		return nil, err
	}

	endpoint := fmt.Sprintf("%s/%s/%s", graphqlBase, qid, operationName)
	params := url.Values{}
	params.Set("variables", string(varsJSON))
	params.Set("features", string(featsJSON))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"?"+params.Encode(), nil)
	if err != nil {
		return nil, fmt.Errorf("%w: building request: %v", ErrRequestFailed, err)
	}
	c.setHeaders(req)

	resp, err := c.dispatch(req, operationName)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRequestFailed, err)
	}
	defer resp.Body.Close()

	if err := c.checkStatus(resp, operationName); err != nil {
		return nil, c.operationError(operationName, req, resp, err)
	}

	decoded := beginObservedDecode(ctx)
	defer func() { decoded(err != nil) }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody))
	if err != nil {
		return nil, fmt.Errorf("%w: reading body: %v", ErrRequestFailed, err)
	}

	envelope, parseErr := decodeGQLResponse(body)
	var data json.RawMessage
	if parseErr == nil {
		data, parseErr = readGQLData(body, envelope)
	}
	if parseErr == nil && decode != nil {
		if decErr := decode(data); decErr != nil {
			parseErr = errors.Join(errResponseDecode, decErr)
		}
	}
	if parseErr == nil {
		notePartialErrors(ctx, envelope)
	}
	if errors.Is(parseErr, ErrRateLimited) {
		wait, reset := providerReset(resp.Header)
		c.recordRateLimit(wait, !reset.IsZero())
		return nil, &RateLimitError{Wait: wait, Reset: reset}
	}
	return data, parseErr
}

func (c *Client) operationError(operation string, req *http.Request, resp *http.Response, err error) error {
	return &OperationError{
		Operation:              operation,
		Status:                 resp.StatusCode,
		ContentType:            strings.TrimSpace(strings.Split(resp.Header.Get("Content-Type"), ";")[0]),
		TransactionIDAttached:  req.Header.Get("X-Client-Transaction-Id") != "",
		TransactionReady:       c.TransactionReady(),
		QueryMetadataRefreshed: c.QueryMetadataRefreshed(),
		Err:                    err,
	}
}

// doGraphQLPOST performs a single GraphQL POST request and decodes the
// envelope without applying its errors.
func (c *Client) doGraphQLPOST(ctx context.Context, qid, operationName string, variables map[string]interface{}) ([]byte, gqlResponse, error) {
	if err := c.waitForGap(ctx, operationName); err != nil {
		return nil, gqlResponse{}, errors.Join(errWriteNotAttempted, err)
	}

	endpoint := fmt.Sprintf("%s/%s/%s", graphqlBase, qid, operationName)

	payload := map[string]interface{}{
		"variables": variables,
		"features":  c.features,
		"queryId":   qid,
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, gqlResponse{}, fmt.Errorf("%w: marshalling body: %v", ErrRequestFailed, err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, gqlResponse{}, fmt.Errorf("%w: building request: %v", ErrRequestFailed, err)
	}
	req.Header.Set("Content-Type", "application/json")
	c.setHeaders(req)

	resp, err := c.dispatch(req, operationName)
	if err != nil {
		return nil, gqlResponse{}, fmt.Errorf("%w: %v", ErrRequestFailed, err)
	}
	defer resp.Body.Close()

	if err := c.checkStatus(resp, operationName); err != nil {
		return nil, gqlResponse{}, err
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody))
	if err != nil {
		return nil, gqlResponse{}, fmt.Errorf("%w: reading body: %v", ErrRequestFailed, err)
	}

	envelope, err := decodeGQLResponse(body)
	return body, envelope, err
}

// restGET performs an authenticated REST API GET request.
func (c *Client) restGET(ctx context.Context, path string, params url.Values) (json.RawMessage, error) {
	if err := c.waitForGap(ctx); err != nil {
		return nil, err
	}

	endpoint := baseURL + path
	if len(params) > 0 {
		endpoint += "?" + params.Encode()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: building request: %v", ErrRequestFailed, err)
	}
	c.setHeaders(req)

	resp, err := c.dispatch(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRequestFailed, err)
	}
	defer resp.Body.Close()

	if err := c.checkStatus(resp); err != nil {
		return nil, err
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody))
	if err != nil {
		return nil, fmt.Errorf("%w: reading body: %v", ErrRequestFailed, err)
	}

	return body, nil
}

// restPOST performs an authenticated REST API POST request.
func (c *Client) restPOST(ctx context.Context, path string, payload interface{}) (json.RawMessage, error) {
	if err := c.waitForGap(ctx); err != nil {
		return nil, errors.Join(errWriteNotAttempted, err)
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("%w: marshalling body: %v", ErrRequestFailed, err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+path, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, fmt.Errorf("%w: building request: %v", ErrRequestFailed, err)
	}
	req.Header.Set("Content-Type", "application/json")
	c.setHeaders(req)

	resp, err := c.dispatch(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRequestFailed, err)
	}
	defer resp.Body.Close()

	if err := c.checkStatus(resp); err != nil {
		return nil, err
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody))
	if err != nil {
		return nil, fmt.Errorf("%w: reading body: %v", ErrRequestFailed, err)
	}

	return body, nil
}

// restFormPOST performs an authenticated form-encoded POST to a REST endpoint.
func (c *Client) restFormPOST(ctx context.Context, path string, form url.Values) (json.RawMessage, error) {
	if err := c.waitForGap(ctx); err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+path, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("%w: building request: %v", ErrRequestFailed, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	c.setHeaders(req)

	resp, err := c.dispatch(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRequestFailed, err)
	}
	defer resp.Body.Close()

	if err := c.checkStatus(resp); err != nil {
		return nil, err
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody))
	if err != nil {
		return nil, fmt.Errorf("%w: reading body: %v", ErrRequestFailed, err)
	}

	return body, nil
}

// DefaultUserAgent returns the default browser User-Agent string used by Client.
func DefaultUserAgent() string { return defaultUserAgent }

func chromeMajorVersion(ua string) string {
	idx := strings.Index(ua, "Chrome/")
	if idx < 0 {
		return ""
	}
	rest := ua[idx+len("Chrome/"):]
	end := 0
	for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
		end++
	}
	return rest[:end]
}

func secChUaPlatform(ua string) string {
	switch {
	case strings.Contains(ua, "Macintosh"):
		return `"macOS"`
	case strings.Contains(ua, "Windows"):
		return `"Windows"`
	case strings.Contains(ua, "Linux"):
		return `"Linux"`
	default:
		return ""
	}
}

// setHeaders sets all required auth and fingerprint headers on the request.
func (c *Client) setHeaders(req *http.Request) {
	req.Header.Set("User-Agent", c.userAgent)
	if major := chromeMajorVersion(c.userAgent); major != "" {
		req.Header.Set("Sec-Ch-Ua", fmt.Sprintf("\"Chromium\";v=%q, \"Google Chrome\";v=%q, \"Not-A.Brand\";v=\"99\"", major, major))
		req.Header.Set("Sec-Ch-Ua-Mobile", "?0")
		if platform := secChUaPlatform(c.userAgent); platform != "" {
			req.Header.Set("Sec-Ch-Ua-Platform", platform)
		}
	}
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Authorization", "Bearer "+bearerToken)
	req.Header.Set("X-Csrf-Token", c.cookies.CT0)
	req.Header.Set("X-Twitter-Active-User", "yes")
	req.Header.Set("X-Twitter-Auth-Type", "OAuth2Session")
	req.Header.Set("X-Twitter-Client-Language", "en")
	req.Header.Set("Referer", baseURL+"/")
	req.Header.Set("Sec-Fetch-Dest", "empty")
	req.Header.Set("Sec-Fetch-Mode", "cors")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Cookie", c.cookieHeader())
	if txID := c.generateTransactionID(req.Method, req.URL.Path); txID != "" {
		req.Header.Set("X-Client-Transaction-Id", txID)
	}
}

// cookieHeader builds the Cookie header value.
func (c *Client) cookieHeader() string {
	var b strings.Builder
	add := func(name, val string) {
		if val == "" {
			return
		}
		if b.Len() > 0 {
			b.WriteString("; ")
		}
		b.WriteString(name)
		b.WriteByte('=')
		b.WriteString(val)
	}
	add("auth_token", c.cookies.AuthToken)
	add("ct0", c.cookies.CT0)
	add("twid", c.cookies.Twid)
	add("kdt", c.cookies.KDT)
	return b.String()
}

// queryID performs a thread-safe lookup of the queryId for a given operation.
func (c *Client) queryID(name string) string {
	c.reqMu.RLock()
	defer c.reqMu.RUnlock()
	return c.queryIDs[name]
}

// waitForGap enforces the leaky-bucket minimum request gap, adapting based
// on X's rate limit headers. When remaining requests are low, the gap widens
// automatically to spread requests across the remaining window. Optional
// positive jitter is part of the shared reservation, so neighboring requests
// cannot consume the same slot while either request waits.
func (c *Client) waitForGap(ctx context.Context, operation ...string) error {
	op := boundedPacingOperation(operation)
	var jitter time.Duration
	if c.requestJitter > 0 {
		jitter = time.Duration(1 + rand.Int64N(int64(c.requestJitter)))
	}
	reservation := c.pacing.reserve(c.minGap, jitter, time.Now(), op)
	if err := waitUntil(ctx, reservation.baseAt, reservation.reason); err != nil {
		return err
	}
	if err := waitUntil(ctx, reservation.at, "jitter"); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return nil
}

func waitUntil(ctx context.Context, at time.Time, reason string) error {
	if wait := time.Until(at); wait > 0 {
		done := beginObservedWait(ctx, reason)
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			done(true)
			return ctx.Err()
		case <-timer.C:
			done(false)
		}
	}
	return ctx.Err()
}

// adaptiveGap returns the delay before the next request based on observed
// rate-limit state. Spreads requests across the window when quota is low;
// waits for reset when quota is exhausted.
func (c *Client) adaptiveGap() time.Duration {
	gap, _ := c.adaptiveGapReason()
	return gap
}

func (c *Client) adaptiveGapReason() (time.Duration, string) {
	c.pacing.rlMu.Lock()
	defer c.pacing.rlMu.Unlock()
	gap, reason := quotaGap(c.pacing.rlState, false, false, c.minGap, time.Now())
	if reason == "spread" || reason == "reset" {
		reason = "quota"
	}
	return gap, reason
}

// updateRateLimit reads rate-limit headers from a response and updates
// the client's tracked state. Call on every HTTP response.
func (c *Client) updateRateLimit(resp *http.Response, operation ...string) {
	h := resp.Header
	var observed RateLimitState
	var hasLimit, hasRemaining, hasReset bool
	if n, err := strconv.Atoi(rlHeader(h, "Limit")); err == nil && n >= 0 && n <= 1000000000 {
		observed.Limit, hasLimit = n, true
	}
	if n, err := strconv.Atoi(rlHeader(h, "Remaining")); err == nil && n >= 0 && n <= 1000000000 {
		observed.Remaining, hasRemaining = n, true
	}
	if ts, err := strconv.ParseInt(rlHeader(h, "Reset"), 10, 64); err == nil && ts >= 0 {
		if ts > 1_000_000_000 {
			observed.Reset = time.Unix(ts, 0)
		} else {
			observed.Reset = time.Now().Add(time.Duration(ts) * time.Second)
		}
		hasReset = true
	}
	c.pacing.observe(observed, hasLimit, hasRemaining, hasReset, boundedPacingOperation(operation))
}

// rlHeader returns the trimmed value of a rate-limit header, checking the four
// most common prefix variants.
func rlHeader(h http.Header, suffix string) string {
	for _, p := range []string{"X-RateLimit-", "X-Rate-Limit-", "X-Ratelimit-", "RateLimit-"} {
		if v := strings.TrimSpace(h.Get(p + suffix)); v != "" {
			return v
		}
	}
	return ""
}

// checkStatus maps HTTP status codes to sentinel errors.
// On non-OK responses, it drains the body so the TCP connection can be reused.
func (c *Client) checkStatus(resp *http.Response, operation ...string) error {
	c.updateRateLimit(resp, operation...)

	if resp.StatusCode == http.StatusOK {
		return nil
	}

	// Read a bounded body snippet so 4xx/5xx surfaces X's reason instead of
	// a bare status code (DM new2 often returns useful JSON on 400).
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody))
	snippet := truncate(strings.TrimSpace(string(body)), 400)
	if resp.StatusCode != http.StatusTooManyRequests {
		if err := classifyRESTErrorBody(body); err != nil {
			return err
		}
	}

	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		return ErrUnauthorized
	case resp.StatusCode == http.StatusForbidden:
		return ErrForbidden
	case resp.StatusCode == http.StatusNotFound:
		return ErrNotFound
	case resp.StatusCode == http.StatusTooManyRequests:
		wait, reset := providerReset(resp.Header)
		c.recordRateLimit(wait, !reset.IsZero())
		return &RateLimitError{Wait: wait, Reset: reset}
	case resp.StatusCode >= 500:
		if snippet != "" {
			return fmt.Errorf("%w: HTTP %d: %s", ErrRequestFailed, resp.StatusCode, snippet)
		}
		return fmt.Errorf("%w: HTTP %d", ErrRequestFailed, resp.StatusCode)
	default:
		if snippet != "" {
			return fmt.Errorf("%w: unexpected HTTP %d: %s", ErrRequestFailed, resp.StatusCode, snippet)
		}
		return fmt.Errorf("%w: unexpected HTTP %d", ErrRequestFailed, resp.StatusCode)
	}
}

// recordRateLimit keeps later calls behind the same provider cooldown.
func (c *Client) recordRateLimit(wait time.Duration, authoritative ...bool) {
	c.pacing.rlMu.Lock()
	c.pacing.rlKnown, c.pacing.rlOperation = false, ""
	c.pacing.rlHasRemaining, c.pacing.rlHasReset = true, true
	c.pacing.resetKnown = len(authoritative) == 1 && authoritative[0]
	c.pacing.rlState.Remaining = 0
	c.pacing.rlState.RetryAfter = wait
	if c.pacing.rlState.Reset.IsZero() || time.Until(c.pacing.rlState.Reset) < wait {
		c.pacing.rlState.Reset = time.Now().Add(wait)
	}
	c.pacing.rlMu.Unlock()
	c.pacing.gapMu.Lock()
	if earliest := time.Now().Add(wait); c.pacing.lastReqAt.Before(earliest) {
		c.pacing.lastReqAt = earliest
	}
	c.pacing.gapMu.Unlock()
}

// classifyRESTErrorBody maps known X REST error payloads to sentinels so
// callers (outbox, MCP) can show actionable failures instead of bare HTTP 400.
func classifyRESTErrorBody(body []byte) error {
	if len(body) == 0 {
		return nil
	}
	var envelope struct {
		Errors []struct {
			Code    gqlErrorCode `json:"code"`
			Message laxString    `json:"message"`
		} `json:"errors"`
	}
	if json.Unmarshal(body, &envelope) != nil || len(envelope.Errors) == 0 {
		lower := strings.ToLower(string(body))
		switch {
		case strings.Contains(lower, "send a direct message"),
			strings.Contains(lower, "cannot send"), strings.Contains(lower, "not allowed to send"):
			return ErrDMClosed
		default:
			return nil
		}
	}
	first := envelope.Errors[0]
	if err := classifyXErrorCode(int(first.Code)); err != nil {
		return err
	}
	msg := strings.ToLower(string(first.Message))
	switch {
	case strings.Contains(msg, "not authenticated"):
		return ErrUnauthorized
	case strings.Contains(msg, "suspended"):
		return ErrSuspended
	case strings.Contains(msg, "rate limit"):
		return ErrRateLimited
	case strings.Contains(msg, "send a direct message"),
		strings.Contains(msg, "cannot send"), strings.Contains(msg, "not allowed to send"):
		return ErrDMClosed
	case strings.Contains(msg, "not found"):
		return ErrNotFound
	default:
		return nil
	}
}

// RateLimitError carries the retry-after duration from a 429 response.
// It wraps ErrRateLimited for errors.Is compatibility.
type RateLimitError struct {
	Wait  time.Duration
	Reset time.Time // nonzero only for an explicit authoritative provider reset/retry header
}

func (e *RateLimitError) Error() string {
	return fmt.Sprintf("%s (retry after %s)", ErrRateLimited.Error(), e.Wait)
}

func (e *RateLimitError) Unwrap() error {
	return ErrRateLimited
}

// decodeGQLResponse decodes a GraphQL envelope; malformed JSON is
// ErrRequestFailed.
func decodeGQLResponse(body []byte) (gqlResponse, error) {
	var envelope gqlResponse
	if err := json.Unmarshal(body, &envelope); err != nil {
		return gqlResponse{}, fmt.Errorf("%w: decoding response: %v (snippet: %s)", ErrRequestFailed, err, truncate(string(body), 300))
	}
	return envelope, nil
}

// writeGQLData applies the write rule: any GraphQL error fails the call.
func writeGQLData(body []byte, envelope gqlResponse) (json.RawMessage, error) {
	if len(envelope.Errors) > 0 {
		return nil, classifyGQLError(envelope.Errors[0])
	}
	if !presentJSON(envelope.Data) {
		return nil, fmt.Errorf("%w: no data in response (snippet: %s)", ErrRequestFailed, truncate(string(body), 300))
	}
	return envelope.Data, nil
}

// readGQLData applies the read rule. When data holds a usable value and every
// error is partial (kind NonFatal, or a path below the root field, such as an
// unavailable quoted post), the data is returned and the errors are dropped.
// Any other error fails the call, mapped to a sentinel.
func readGQLData(body []byte, envelope gqlResponse) (json.RawMessage, error) {
	if len(envelope.Errors) > 0 {
		for _, e := range envelope.Errors {
			if !e.partial() {
				return nil, classifyGQLError(e)
			}
		}
		if !usableData(envelope.Data, "") {
			return nil, classifyGQLError(envelope.Errors[0])
		}
	}
	if !presentJSON(envelope.Data) {
		return nil, fmt.Errorf("%w: no data in response (snippet: %s)", ErrRequestFailed, truncate(string(body), 300))
	}
	return envelope.Data, nil
}

// usableData reports whether data is an object whose root field (any field
// when root is empty) holds something other than null, {} or [].
func usableData(data json.RawMessage, root string) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil {
		return false
	}
	for name, value := range fields {
		if (root == "" || name == root) && nonEmptyJSON(value) {
			return true
		}
	}
	return false
}

// presentJSON reports whether v is present and not null.
func presentJSON(v json.RawMessage) bool {
	v = bytes.TrimSpace(v)
	return len(v) > 0 && string(v) != "null"
}

// nonEmptyJSON reports whether v is present and not null, {} or [].
func nonEmptyJSON(v json.RawMessage) bool {
	if !presentJSON(v) {
		return false
	}
	v = bytes.TrimSpace(v)
	switch v[0] {
	case '{':
		var m map[string]json.RawMessage
		return json.Unmarshal(v, &m) != nil || len(m) > 0
	case '[':
		var a []json.RawMessage
		return json.Unmarshal(v, &a) != nil || len(a) > 0
	}
	return true
}

// classifyGQLError maps one GraphQL error to a sentinel. Code cases run
// before the message-substring cases.
func classifyGQLError(e gqlError) error {
	if err := classifyXErrorCode(e.code()); err != nil {
		return err
	}
	msg := strings.ToLower(string(e.Message))
	switch {
	case strings.Contains(msg, "challenge") ||
		strings.Contains(msg, "verification required") ||
		strings.Contains(msg, "verify your identity"):
		return ErrChallenge
	case strings.Contains(msg, "not authenticated"):
		return ErrUnauthorized
	case strings.Contains(msg, "suspended") || strings.Contains(msg, "denysuspendedusers"):
		return ErrSuspended
	case strings.Contains(msg, "not found"):
		return ErrNotFound
	case strings.Contains(msg, "rate limit"):
		return ErrRateLimited
	case strings.Contains(msg, "already retweeted"):
		return ErrAlreadyRetweeted
	case strings.Contains(msg, "send a direct message"):
		return ErrDMClosed
	case strings.Contains(msg, "forbidden") || strings.Contains(msg, "not allowed"):
		return ErrForbidden
	default:
		return fmt.Errorf("%w: %s (code %d)", ErrRequestFailed, string(e.Message), e.code())
	}
}

// parseRetryAfter parses rate-limit headers. Handles three formats:
// - Seconds integer (Retry-After: 60)
// - Unix epoch timestamp (X-Rate-Limit-Reset: 1716000000)
// - HTTP-date (Retry-After: Mon, 01 Jan 2024 00:00:00 GMT)
func parseRetryAfter(val string, fallback time.Duration) time.Duration {
	if val == "" {
		return fallback
	}
	trimmed := strings.TrimSpace(val)
	if n, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
		if n > 1_000_000_000 {
			// Unix timestamp — compute duration until that time.
			if d := time.Until(time.Unix(n, 0)); d > 0 {
				return d
			}
			return fallback
		}
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(trimmed); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return fallback
}

// isNonRetriable reports whether err should not be retried. X enforcement and
// content rejections (226, 185/344, 187, 385/433, 186, 327, 349, media codes)
// are final: repeating the request only hits X again on a flagged account.
func isNonRetriable(err error) bool {
	return errors.Is(err, ErrInvalidAuth) ||
		errors.Is(err, ErrUnauthorized) ||
		errors.Is(err, ErrForbidden) ||
		errors.Is(err, ErrNotFound) ||
		errors.Is(err, ErrSuspended) ||
		errors.Is(err, ErrInvalidParams) ||
		errors.Is(err, ErrQueryIDStale) ||
		errors.Is(err, ErrChallenge) ||
		errors.Is(err, ErrAutomatedRequest) ||
		errors.Is(err, ErrDailyPostLimit) ||
		errors.Is(err, ErrPostingLimited) ||
		errors.Is(err, ErrDuplicatePost) ||
		errors.Is(err, ErrReplyRestricted) ||
		errors.Is(err, ErrTweetTooLong) ||
		errors.Is(err, ErrAlreadyRetweeted) ||
		errors.Is(err, ErrDMClosed) ||
		errors.Is(err, ErrMediaRejected)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
